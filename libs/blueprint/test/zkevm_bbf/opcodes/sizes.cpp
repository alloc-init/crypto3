#define BOOST_TEST_MODULE blueprint_plonk_opcodes_test_sizes

#include <algorithm>
#include <array>
#include <cstddef>
#include <string>
#include <utility>
#include <vector>

#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/fields/babybear/base_field.hpp>
#include <nil/blueprint/zkevm_bbf/input_generators/basic_input_generator.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/opcode_tester.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/codesize.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/msize.hpp>

using namespace nil::blueprint;
using namespace nil::blueprint::bbf;
using namespace nil::crypto3;

namespace {
    using field_type = algebra::fields::babybear;
    using value_type = field_type::value_type;
    using variable = zk::snark::plonk_variable<value_type>;
    using state_type = zkevm_small_field::state_vars<field_type, GenerationStage::constraints>;
    using opcode_type = zkevm_small_field::opcode_abstract<field_type>;

    class size_opcode_check {
        const std::vector<std::size_t> opcode_columns = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9};
        zk::snark::plonk_assignment_table<field_type> assignment {18, 0, 0, 0};
        context<field_type, GenerationStage::assignment> assignment_context {assignment, 3};
        context<field_type, GenerationStage::constraints> constraint_context {assignment.get_description(), 3};

        state_type write_state(std::size_t row, const zkevm_state &state) {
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
        }

    public:
        size_opcode_check(opcode_type &opcode, const zkevm_state &current, const zkevm_state &next) {
            auto opcode_assignment = assignment_context.subcontext(opcode_columns, 1, 1);
            opcode.fill_context(opcode_assignment, current);
            const std::vector<state_type> states = {{}, write_state(1, current), write_state(2, next)};
            auto opcode_constraints = constraint_context.subcontext(opcode_columns, 1, 1);
            opcode.fill_context(opcode_constraints, zkevm_small_field::zkevm_state_vars<field_type>(states, 1));
        }

        bool gates_hold() {
            // These cells are range-checked globally when the opcode is placed in the EVM circuit.
            for (const auto column : opcode_columns) {
                if (assignment.witness(column, 1).to_integral() >= 65536) {
                    return false;
                }
            }
            for (const auto &[rows, constraints] : constraint_context.get_constraints()) {
                for (auto row : rows) {
                    for (const auto &[constraint, name] : constraints) {
                        if (!constraint.evaluate(row, assignment).is_zero()) {
                            return false;
                        }
                    }
                }
            }
            return true;
        }

        std::vector<value_type> lookup(const std::string &table_name) {
            for (const auto &[rows, entries] : constraint_context.get_lookup_constraints()) {
                for (const auto &[table, columns] : entries) {
                    if (table != table_name) {
                        continue;
                    }
                    std::vector<value_type> result;
                    for (auto row : rows) {
                        for (const auto &column : columns) {
                            result.push_back(column.evaluate(row, assignment));
                        }
                    }
                    return result;
                }
            }
            return {};
        }

        void replace_size_limbs(std::size_t size) {
            assignment.witness(0, 1) = size % 65536;
            assignment.witness(1, 1) = size / 65536;
        }
    };

    std::vector<value_type> stack_lookup(const zkevm_state &state, zkevm_word_type result) {
        std::vector<value_type> tuple = {std::size_t(rw_operation_type::stack), state.call_id(), state.stack_size(),
                                         state.rw_counter(), 1};
        for (auto limb : w_to_16(result)) {
            tuple.emplace_back(limb);
        }
        return tuple;
    }
}    // namespace

BOOST_AUTO_TEST_CASE(size_opcodes_accept_trace_and_reject_wrong_outputs) {
    zkevm_opcode_tester program;
    program.push_opcode(zkevm_opcode::MSIZE);
    program.push_opcode(zkevm_opcode::PUSH1, 0x5bu);
    program.push_opcode(zkevm_opcode::PUSH1, 32u);
    program.push_opcode(zkevm_opcode::MSTORE8);
    program.push_opcode(zkevm_opcode::MSIZE);
    program.push_opcode(zkevm_opcode::CODESIZE);
    program.push_opcode(zkevm_opcode::STOP);

    const auto code = program.get_bytecode();
    opcode_tester_block_loader loader(program);
    zkevm_basic_input_generator trace((abstract_block_loader *)&loader);
    BOOST_REQUIRE(trace.get_execution_status());

    const auto states = trace.zkevm_states();
    const auto rw_operations = trace.short_rw_operations();
    const auto codesize = opcode_to_number(zkevm_opcode::CODESIZE);
    const auto msize = opcode_to_number(zkevm_opcode::MSIZE);
    zkevm_small_field::zkevm_codesize_operation<field_type> code_op;
    zkevm_small_field::zkevm_msize_operation<field_type> memory_op;
    std::size_t code_checks = 0;
    std::size_t memory_checks = 0;

    for (std::size_t i = 0; i + 1 < states.size(); ++i) {
        const auto &current = states[i];
        if (current.opcode() != codesize && current.opcode() != msize) {
            continue;
        }

        const bool is_codesize = current.opcode() == codesize;
        const std::size_t expected = is_codesize ? code.size() : (memory_checks == 0 ? 0 : 64);
        const auto rw = std::find_if(rw_operations.begin(), rw_operations.end(), [&](const auto &row) {
            return row.op == rw_operation_type::stack && row.id == current.call_id() &&
                   row.rw_counter == current.rw_counter() && row.is_write;
        });
        BOOST_REQUIRE(rw != rw_operations.end());
        BOOST_CHECK_EQUAL(rw->value, expected);

        opcode_type &opcode = is_codesize ? static_cast<opcode_type &>(code_op) : static_cast<opcode_type &>(memory_op);
        size_opcode_check check(opcode, current, states[i + 1]);
        BOOST_CHECK(check.gates_hold());
        BOOST_CHECK(check.lookup("zkevm_rw_256") == stack_lookup(current, rw->value));

        if (is_codesize) {
            ++code_checks;
            BOOST_CHECK_EQUAL(current.bytecode_size(), expected);
            const std::vector<value_type> header = {1, 0, code.size(), 0, 1};
            BOOST_CHECK(check.lookup("zkevm_bytecode") == header);

            auto wrong_length =
                zkevm_state(current.call_id(), current.bytecode_hash(), current.pc(), codesize, current.stack_size(),
                            current.memory_size(), current.gas(), current.rw_counter());
            wrong_length.load_size_t_field(zkevm_state_size_t_field::bytecode_size, expected + 1);
            size_opcode_check wrong(code_op, wrong_length, states[i + 1]);
            BOOST_CHECK(wrong.gates_hold());
            BOOST_CHECK(wrong.lookup("zkevm_rw_256") == stack_lookup(current, expected + 1));
            BOOST_CHECK(wrong.lookup("zkevm_bytecode") != header);

            // The incorrect limbs reconstruct to the same header field element after reduction.
            check.replace_size_limbs(expected + std::size_t(field_type::modulus));
            BOOST_CHECK(check.lookup("zkevm_bytecode") == header);
        } else {
            ++memory_checks;
            check.replace_size_limbs(expected + 32);
        }
        BOOST_CHECK(!check.gates_hold());
    }

    BOOST_CHECK_EQUAL(code_checks, 1);
    BOOST_CHECK_EQUAL(memory_checks, 2);
}

BOOST_AUTO_TEST_CASE(msize_rounds_across_stack_limbs) {
    zkevm_small_field::zkevm_msize_operation<field_type> opcode;
    const auto msize = opcode_to_number(zkevm_opcode::MSIZE);
    const auto stop = opcode_to_number(zkevm_opcode::STOP);
    for (auto [input, output] : {std::pair {65535u, 65536u}, std::pair {65536u, 65536u}, std::pair {65537u, 65568u}}) {
        const zkevm_state current(1, 0, 7, msize, 0, input, 2, 5);
        const zkevm_state next(1, 0, 8, stop, 1, input, 0, 6);
        size_opcode_check check(opcode, current, next);
        BOOST_CHECK(check.gates_hold());
        BOOST_CHECK(check.lookup("zkevm_rw_256") == stack_lookup(current, output));
    }
}
