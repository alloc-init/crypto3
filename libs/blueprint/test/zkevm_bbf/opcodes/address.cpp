#define BOOST_TEST_MODULE blueprint_plonk_opcodes_test_address

#include <algorithm>
#include <array>
#include <cstddef>
#include <iterator>
#include <tuple>
#include <vector>

#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/curves/alt_bn128.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/alt_bn128.hpp>
#include <nil/blueprint/bbf/circuit_builder.hpp>
#include <nil/crypto3/algebra/fields/babybear/base_field.hpp>
#include <nil/blueprint/zkevm_bbf/input_generators/basic_input_generator.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/opcode_tester.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/address.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/circuits/zkevm.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/circuits/zkevm_wide.hpp>

using namespace nil::blueprint;
using namespace nil::blueprint::bbf;
using namespace nil::crypto3;

BOOST_AUTO_TEST_CASE(address_matches_the_current_call_context) {
    using field_type = algebra::fields::babybear;
    using value_type = field_type::value_type;
    using variable = zk::snark::plonk_variable<value_type>;
    using state_type = zkevm_small_field::state_vars<field_type, GenerationStage::constraints>;

    zkevm_opcode_tester program;
    program.push_opcode(zkevm_opcode::ADDRESS);
    program.push_opcode(zkevm_opcode::STOP);
    opcode_tester_block_loader loader(program);
    const auto expected_address = std::get<0>(loader.load_transaction(0)).to;
    zkevm_basic_input_generator trace((abstract_block_loader *)&loader);
    BOOST_REQUIRE(trace.get_execution_status());

    const auto states = trace.zkevm_states();
    const auto step = std::find_if(states.begin(), states.end(), [](const auto &state) {
        return state.opcode() == opcode_to_number(zkevm_opcode::ADDRESS);
    });
    BOOST_REQUIRE(step != states.end());
    BOOST_REQUIRE(std::next(step) != states.end());
    BOOST_CHECK_EQUAL(step->call_context_address(), expected_address);
    BOOST_CHECK((expected_address >> 144) != 0);
    BOOST_CHECK((expected_address >> 160) == 0);

    const auto rw_operations = trace.short_rw_operations();
    const auto address_field = std::size_t(call_context_field::call_context_address);
    const auto header = std::find_if(rw_operations.begin(), rw_operations.end(), [&](const auto &row) {
        return row.op == rw_operation_type::call_context && row.id == step->call_id() && row.address == address_field &&
               row.rw_counter == step->call_id() + address_field && !row.is_write;
    });
    const auto stack = std::find_if(rw_operations.begin(), rw_operations.end(), [&](const auto &row) {
        return row.op == rw_operation_type::stack && row.id == step->call_id() && row.address == step->stack_size() &&
               row.rw_counter == step->rw_counter() && row.is_write;
    });
    BOOST_REQUIRE(header != rw_operations.end());
    BOOST_REQUIRE(stack != rw_operations.end());
    BOOST_CHECK_EQUAL(header->value, expected_address);
    BOOST_CHECK_EQUAL(stack->value, expected_address);

    const auto lookup_row = [](const short_rw_operation &row) {
        std::vector<value_type> result = {std::size_t(row.op), row.id, row.address, row.rw_counter, row.is_write};
        for (auto limb : w_to_16(row.value)) {
            result.emplace_back(limb);
        }
        return result;
    };

    const std::vector<std::size_t> opcode_columns = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14};
    zk::snark::plonk_assignment_table<field_type> assignment(opcode_columns.size() + 8, 0, 0, 0);
    context<field_type, GenerationStage::assignment> assignment_context(assignment, 3);
    auto opcode_assignment = assignment_context.subcontext(opcode_columns, 1, 1);
    zkevm_small_field::zkevm_address_operation<field_type> opcode;
    opcode.fill_context(opcode_assignment, *step);

    auto write_state = [&](std::size_t row, const zkevm_state &state) {
        const std::array<value_type, 8> values = {state.call_id(),
                                                  1,
                                                  state.pc(),
                                                  state.opcode(),
                                                  state.gas(),
                                                  state.stack_size(),
                                                  (state.memory_size() + 31) / 32,
                                                  state.rw_counter()};
        std::array<state_type::TYPE, 8> cells;
        for (std::size_t i = 0; i < values.size(); ++i) {
            const auto column = opcode_columns.size() + i;
            assignment.witness(column, row) = values[i];
            cells[i] = variable(column, row, false, variable::column_type::witness);
        }
        return state_type {cells[0], cells[1], cells[2], cells[3], cells[4], cells[5], cells[6], cells[7]};
    };
    const std::vector<state_type> constraint_states = {{}, write_state(1, *step), write_state(2, *std::next(step))};
    context<field_type, GenerationStage::constraints> constraint_context(assignment.get_description(), 3);
    auto opcode_constraints = constraint_context.subcontext(opcode_columns, 1, 1);
    opcode.fill_context(opcode_constraints, zkevm_small_field::zkevm_state_vars<field_type>(constraint_states, 1));

    const auto gates_hold = [&]() {
        const auto constraints = opcode_constraints.get_constraints();
        for (const auto &[rows, expressions] : constraints) {
            for (auto row : rows) {
                for (const auto &[expression, name] : expressions) {
                    if (!expression.evaluate(row, assignment).is_zero()) {
                        return false;
                    }
                }
            }
        }
        return !constraints.empty();
    };
    const auto lookup_matches = [&](const std::vector<value_type> &expected) {
        for (const auto &[rows, entries] : opcode_constraints.get_lookup_constraints()) {
            for (const auto &[table, columns] : entries) {
                if (table != "zkevm_rw_256") {
                    continue;
                }
                for (auto row : rows) {
                    std::vector<value_type> values;
                    for (const auto &column : columns) {
                        values.push_back(column.evaluate(row, assignment));
                    }
                    if (values == expected) {
                        return true;
                    }
                }
            }
        }
        return false;
    };

    BOOST_CHECK(gates_hold());
    BOOST_CHECK(lookup_matches(lookup_row(*header)));
    BOOST_CHECK(lookup_matches(lookup_row(*stack)));

    auto wide_stack = *stack;
    wide_stack.value |= zkevm_word_type(1) << 160;
    BOOST_CHECK(!lookup_matches(lookup_row(wide_stack)));

    // Alter the most significant address limb and the stack write while keeping the header fixed.
    assignment.witness(0, 1) += 1;
    auto forged_stack = *stack;
    forged_stack.value += zkevm_word_type(1) << 144;
    BOOST_CHECK(gates_hold());
    BOOST_CHECK(lookup_matches(lookup_row(forged_stack)));
    BOOST_CHECK(!lookup_matches(lookup_row(*header)));
}

namespace {
    using big_field = algebra::curves::alt_bn128_254::scalar_field_type;

    template<template<typename, GenerationStage> class Executor>
    void check_big_field_address() {
        zkevm_opcode_tester program;
        program.push_opcode(zkevm_opcode::ADDRESS);
        program.push_opcode(zkevm_opcode::STOP);
        opcode_tester_block_loader loader(program);
        zkevm_basic_input_generator trace((abstract_block_loader *)&loader);
        BOOST_REQUIRE(trace.get_execution_status());

        typename Executor<big_field, GenerationStage::assignment>::input_type input;
        input.rlc_challenge = 7;
        input.bytecodes = trace.bytecodes();
        input.keccak_buffers = trace.keccaks();
        input.rw_operations = trace.short_rw_operations();
        input.copy_events = trace.copy_events();
        input.zkevm_states = trace.zkevm_states();
        input.state_operations = trace.state_operations();
        input.exponentiations = trace.exponentiations();

        const auto step = std::find_if(input.zkevm_states.begin(), input.zkevm_states.end(), [](const auto &state) {
            return state.opcode() == opcode_to_number(zkevm_opcode::ADDRESS);
        });
        BOOST_REQUIRE(step != input.zkevm_states.end());
        const auto address_field = std::size_t(call_context_field::call_context_address);
        const auto header = std::find_if(input.rw_operations.begin(), input.rw_operations.end(), [&](const auto &row) {
            return row.op == rw_operation_type::call_context && row.id == step->call_id() &&
                   row.address == address_field && row.rw_counter == step->call_id() + address_field && !row.is_write;
        });
        BOOST_REQUIRE(header != input.rw_operations.end());
        BOOST_REQUIRE_EQUAL(header->value, step->call_context_address());
        BOOST_REQUIRE((header->value >> 144) != 0);

        circuit_builder<big_field, Executor, std::size_t, std::size_t, std::size_t, std::size_t, std::size_t,
                        std::size_t>
            builder(64, 16, 128, 16, 32, 64);
        auto satisfied = [&] {
            auto [assignment, component, description] = builder.assign(input);
            return builder.is_satisfied(assignment);
        };
        {
            auto [assignment, component, description] = builder.assign(input);
            BOOST_REQUIRE(builder.is_satisfied(assignment));
            std::size_t row = 0;
            while (row < 64 && assignment.witness(4, row) != opcode_to_number(zkevm_opcode::ADDRESS))
                ++row;
            BOOST_REQUIRE(row < 64);
            assignment.witness(4, row) = opcode_to_number(zkevm_opcode::BALANCE);
            BOOST_CHECK(!builder.is_satisfied(assignment));
        }

        auto bytecodes = input.bytecodes.get_data();
        const auto code = std::find_if(bytecodes.begin(), bytecodes.end(),
                                       [&](const auto &entry) { return entry.second == step->bytecode_hash(); });
        BOOST_REQUIRE(code != bytecodes.end());
        code->first.at(step->pc()) = opcode_to_number(zkevm_opcode::BALANCE);
        input.bytecodes.fill_data(bytecodes);
        BOOST_CHECK(!satisfied());
        input.bytecodes = trace.bytecodes();

        header->value ^= zkevm_word_type(1) << 144;
        BOOST_CHECK(!satisfied());
        header->value ^= zkevm_word_type(1) << 144;

        const auto stack = std::find_if(input.rw_operations.begin(), input.rw_operations.end(), [&](const auto &row) {
            return row.op == rw_operation_type::stack && row.id == step->call_id() && row.is_write &&
                   row.address == step->stack_size() && row.rw_counter == step->rw_counter();
        });
        BOOST_REQUIRE(stack != input.rw_operations.end());
        stack->value ^= 1;
        BOOST_CHECK(!satisfied());
        stack->value ^= 1;

        for (const std::size_t opcode : {0x31, 0x3b, 0xf1, 0xf4, 0xfa, 0x32, 0x1ff}) {
            *step = zkevm_state(step->call_id(), step->bytecode_hash(), step->pc(), opcode, step->stack_size(),
                                step->memory_size(), step->gas(), step->rw_counter());
            BOOST_CHECK_THROW(builder.assign(input), std::invalid_argument);
        }
    }
}    // namespace

BOOST_AUTO_TEST_CASE(big_field_opcode_dispatch_uses_implemented_selectors) {
    const auto &selectors = zkevm_big_field::get_opcode_selector_list<big_field>();
    for (std::size_t i = 0; i < selectors.size(); ++i) {
        BOOST_CHECK_EQUAL(zkevm_big_field::opcode_selector_index<big_field>(opcode_to_number(selectors[i])), i);
    }
    for (auto opcode :
         {zkevm_opcode::ADDRESS, zkevm_opcode::MULMOD, zkevm_opcode::EXP, zkevm_opcode::err1, zkevm_opcode::padding,
          zkevm_opcode::start_block, zkevm_opcode::end_block, zkevm_opcode::start_transaction,
          zkevm_opcode::end_transaction, zkevm_opcode::start_call, zkevm_opcode::end_call}) {
        BOOST_CHECK(selectors.at(zkevm_big_field::opcode_selector_index<big_field>(opcode_to_number(opcode))) ==
                    opcode);
    }
}

BOOST_AUTO_TEST_CASE(big_field_compact_address) {
    check_big_field_address<zkevm_big_field::zkevm>();
}

BOOST_AUTO_TEST_CASE(big_field_wide_address) {
    check_big_field_address<zkevm_big_field::zkevm_wide>();
}
