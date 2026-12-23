#define BOOST_TEST_MODULE blueprint_plonk_opcodes_test_push_truncated

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <numeric>
#include <vector>

#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/fields/babybear/base_field.hpp>
#include <nil/blueprint/zkevm_bbf/input_generators/basic_input_generator.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/opcode_tester.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/pushx.hpp>

using namespace nil::blueprint;
using namespace nil::blueprint::bbf;
using namespace nil::crypto3;

BOOST_AUTO_TEST_CASE(push32_pads_missing_bytes_on_the_right) {
    using field_type = algebra::fields::babybear;
    using value_type = field_type::value_type;
    using variable = zk::snark::plonk_variable<value_type>;
    using state_type = zkevm_small_field::state_vars<field_type, GenerationStage::constraints>;

    zkevm_opcode_tester program;
    program.push_metadata({0x7f, 0x12});    // The helper appends its two-byte length, yielding 7f 12 00 02.
    const auto code = program.get_bytecode();
    const std::vector<std::uint8_t> expected_code = {0x7f, 0x12, 0, 2};
    const zkevm_word_type expected_word = zkevm_word_type(0x120002) << 232;
    BOOST_REQUIRE(code == expected_code);

    opcode_tester_block_loader loader(program);
    zkevm_basic_input_generator trace((abstract_block_loader *)&loader);
    BOOST_REQUIRE(trace.get_execution_status());

    const auto states = trace.zkevm_states();
    const auto step = std::find_if(states.begin(), states.end(), [](const auto &state) {
        return state.opcode() == opcode_to_number(zkevm_opcode::PUSH32);
    });
    BOOST_REQUIRE(step != states.end());
    const auto next = std::next(step);
    BOOST_REQUIRE(next != states.end());
    BOOST_CHECK_EQUAL(step->bytecode_size(), code.size());
    BOOST_CHECK_EQUAL(step->additional_input(), expected_word);
    BOOST_CHECK_EQUAL(next->opcode(), opcode_to_number(zkevm_opcode::STOP));
    BOOST_CHECK_EQUAL(next->pc(), step->pc() + 33);

    const auto rw_operations = trace.short_rw_operations();
    const auto stack = std::find_if(rw_operations.begin(), rw_operations.end(), [&](const auto &row) {
        return row.op == rw_operation_type::stack && row.id == step->call_id() &&
               row.rw_counter == step->rw_counter() && row.is_write;
    });
    BOOST_REQUIRE(stack != rw_operations.end());
    BOOST_CHECK_EQUAL(stack->value, expected_word);

    std::vector<std::size_t> opcode_columns(34);
    std::iota(opcode_columns.begin(), opcode_columns.end(), 0);
    zk::snark::plonk_assignment_table<field_type> assignment(opcode_columns.size() + 8, 0, 0, 0);
    context<field_type, GenerationStage::assignment> assignment_context(assignment, 4);
    auto opcode_assignment = assignment_context.subcontext(opcode_columns, 1, 2);
    zkevm_small_field::zkevm_pushx_operation<field_type> opcode(32);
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
    const std::vector<state_type> constraint_states = {
        {}, write_state(1, *step), write_state(2, *step), write_state(3, *next)};
    context<field_type, GenerationStage::constraints> constraint_context(assignment.get_description(), 4);
    auto opcode_constraints = constraint_context.subcontext(opcode_columns, 1, 2);
    opcode.fill_context(opcode_constraints, zkevm_small_field::zkevm_state_vars<field_type>(constraint_states, 2));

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

    std::vector<value_type> expected_stack = {std::size_t(stack->op), stack->id, stack->address, stack->rw_counter,
                                              stack->is_write};
    for (auto limb : w_to_16(stack->value)) {
        expected_stack.emplace_back(limb);
    }
    const std::vector<value_type> header = {1, 0, code.size(), 0, 1};
    const std::vector<value_type> zero(5);
    std::size_t stack_lookups = 0, headers = 0, present = 0, absent = 0, bounds = 0;
    for (const auto &[rows, entries] : opcode_constraints.get_lookup_constraints()) {
        for (const auto &[table, columns] : entries) {
            for (auto row : rows) {
                std::vector<value_type> tuple;
                for (const auto &column : columns) {
                    tuple.push_back(column.evaluate(row, assignment));
                }
                if (table == "zkevm_rw_256") {
                    ++stack_lookups;
                    BOOST_CHECK(tuple == expected_stack);
                } else if (table == "chunk_16_bits/full") {
                    ++bounds;
                    BOOST_REQUIRE_EQUAL(tuple.size(), 1);
                    BOOST_CHECK(tuple[0].to_integral() < 65536);
                } else if (tuple == header) {
                    ++headers;
                } else if (tuple == zero) {
                    ++absent;
                } else {
                    BOOST_REQUIRE_EQUAL(table, "zkevm_bytecode");
                    BOOST_REQUIRE_EQUAL(tuple.size(), 5);
                    const auto index = std::size_t(tuple[1].to_integral());
                    BOOST_REQUIRE(index > 0);
                    BOOST_REQUIRE(index < code.size());
                    BOOST_CHECK((tuple == std::vector<value_type> {2, index, code[index], 0, 1}));
                    ++present;
                }
            }
        }
    }
    BOOST_CHECK_EQUAL(stack_lookups, 1);
    BOOST_CHECK_EQUAL(headers, 1);
    BOOST_CHECK_EQUAL(bounds, 3);
    BOOST_CHECK_EQUAL(present, 3);
    BOOST_CHECK_EQUAL(absent, 29);
    BOOST_CHECK(gates_hold());

    assignment.witness(3, 1) = 0x42;
    BOOST_CHECK(!gates_hold());
    assignment.witness(3, 1) = 0;

    // Both bytes here are zero. Swapping their presence preserves the count but breaks the prefix.
    assignment.witness(17, 1) = 0;
    assignment.witness(19, 1) = 1;
    BOOST_CHECK(!gates_hold());
}
