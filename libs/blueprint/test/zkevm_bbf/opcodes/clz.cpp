#define BOOST_TEST_MODULE blueprint_plonk_opcodes_test_clz

#include <algorithm>
#include <array>
#include <cstddef>
#include <numeric>
#include <vector>

#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/fields/babybear/base_field.hpp>
#include <nil/blueprint/zkevm_bbf/input_generators/basic_input_generator.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/opcode_tester.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/clz.hpp>

using namespace nil::blueprint;
using namespace nil::blueprint::bbf;
using namespace nil::crypto3;

namespace {
    using field_type = algebra::fields::babybear;
    using value_type = field_type::value_type;
    using variable = zk::snark::plonk_variable<value_type>;
    using state_type = zkevm_small_field::state_vars<field_type, GenerationStage::constraints>;

    std::vector<value_type> rw_tuple(const short_rw_operation &row) {
        std::vector<value_type> tuple = {std::size_t(row.op), row.id, row.address, row.rw_counter, row.is_write};
        for (auto limb : w_to_16(row.value)) {
            tuple.emplace_back(limb);
        }
        return tuple;
    }

    void check_clz_step(const zkevm_state &step, const zkevm_state &next, const short_rw_operation &read,
                        const short_rw_operation &write, bool check_mutation) {
        std::vector<std::size_t> opcode_columns(38);
        std::iota(opcode_columns.begin(), opcode_columns.end(), 0);
        zk::snark::plonk_assignment_table<field_type> assignment(opcode_columns.size() + 8, 0, 0, 0);
        context<field_type, GenerationStage::assignment> assignment_context(assignment, 3);
        auto opcode_assignment = assignment_context.subcontext(opcode_columns, 1, 1);
        zkevm_small_field::zkevm_clz_operation<field_type> opcode;
        opcode.fill_context(opcode_assignment, step);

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
        const std::vector<state_type> constraint_states = {{}, write_state(1, step), write_state(2, next)};
        context<field_type, GenerationStage::constraints> constraint_context(assignment.get_description(), 3);
        auto opcode_constraints = constraint_context.subcontext(opcode_columns, 1, 1);
        opcode.fill_context(opcode_constraints, zkevm_small_field::zkevm_state_vars<field_type>(constraint_states, 1));

        const auto constraints_hold = [&]() {
            for (const auto &[rows, expressions] : opcode_constraints.get_constraints()) {
                for (auto row : rows) {
                    for (const auto &[expression, name] : expressions) {
                        if (!expression.evaluate(row, assignment).is_zero()) {
                            return false;
                        }
                    }
                }
            }
            return true;
        };
        const auto read_tuple = rw_tuple(read);
        const auto lookups_hold = [&](const short_rw_operation &expected_write) {
            const auto write_tuple = rw_tuple(expected_write);
            std::size_t rw_count = 0, clz_count = 0;
            for (const auto &[rows, entries] : opcode_constraints.get_lookup_constraints()) {
                for (const auto &[table, columns] : entries) {
                    for (auto row : rows) {
                        std::vector<value_type> tuple;
                        for (const auto &column : columns) {
                            tuple.push_back(column.evaluate(row, assignment));
                        }
                        if (table == "zkevm_rw_256") {
                            if (tuple != read_tuple && tuple != write_tuple) {
                                return false;
                            }
                            ++rw_count;
                        } else if (table == "chunk_16_bits/full") {
                            if (tuple.size() != 1 || tuple.front().to_integral() >= 65536) {
                                return false;
                            }
                        } else if (table == "zkevm_clz_16/full") {
                            if (tuple.size() != 3) {
                                return false;
                            }
                            const auto count = std::size_t(tuple[1].to_integral());
                            if (tuple[0] == 0) {
                                if (count != 0 || tuple[2] != 0) {
                                    return false;
                                }
                            } else if (tuple[0] != 1 || count > 15 || tuple[2] != (1u << (15 - count))) {
                                return false;
                            }
                            ++clz_count;
                        } else {
                            return false;
                        }
                    }
                }
            }
            return rw_count == 2 && clz_count == 1;
        };

        BOOST_CHECK(constraints_hold());
        BOOST_CHECK(lookups_hold(write));
        if (check_mutation) {
            // Corrupt the bit-count witness and stack write while keeping the selected bit fixed.
            assignment.witness(32, 1) += 1;
            auto forged_write = write;
            forged_write.value += 1;
            BOOST_CHECK(constraints_hold());
            BOOST_CHECK(!lookups_hold(forged_write));
            assignment.witness(32, 1) -= 1;

            assignment.witness(16, 1) = 1;
            BOOST_CHECK(!constraints_hold());
        }
    }
}    // namespace

BOOST_AUTO_TEST_CASE(clz_counts_all_limb_boundaries_and_zero) {
    BOOST_CHECK_EQUAL(opcode_to_number(zkevm_opcode::CLZ), 0x1e);
    BOOST_CHECK(opcode_from_number(0x1e) == zkevm_opcode::CLZ);
    zkevm_opcode_tester program;
    std::vector<zkevm_word_type> inputs = {0};
    std::vector<std::size_t> expected = {256};
    for (const auto bit : {255u, 254u, 240u, 239u, 128u, 127u, 16u, 15u, 1u, 0u}) {
        auto value = zkevm_word_type(1) << bit;
        if (bit > 0) {
            value |= 1;
        }
        inputs.push_back(value);
        expected.push_back(255 - bit);
    }
    for (const auto &value : inputs) {
        program.push_opcode(zkevm_opcode::PUSH32, value);
        program.push_opcode(zkevm_opcode::CLZ);
    }
    program.push_opcode(zkevm_opcode::STOP);

    opcode_tester_block_loader loader(program);
    zkevm_basic_input_generator trace((abstract_block_loader *)&loader);
    BOOST_REQUIRE(trace.get_execution_status());
    const auto states = trace.zkevm_states();
    const auto rw_operations = trace.short_rw_operations();

    std::size_t checked = 0;
    for (std::size_t i = 0; i + 1 < states.size(); ++i) {
        const auto &step = states[i];
        if (step.opcode() != 0x1e) {
            continue;
        }
        BOOST_REQUIRE_LT(checked, inputs.size());
        const auto &next = states[i + 1];
        BOOST_CHECK_EQUAL(step.stack_top(), inputs[checked]);
        BOOST_CHECK_EQUAL(step.gas() - next.gas(), 5);
        const auto read = std::find_if(rw_operations.begin(), rw_operations.end(), [&](const auto &row) {
            return row.op == rw_operation_type::stack && !row.is_write && row.id == step.call_id() &&
                   row.rw_counter == step.rw_counter();
        });
        const auto write = std::find_if(rw_operations.begin(), rw_operations.end(), [&](const auto &row) {
            return row.op == rw_operation_type::stack && row.is_write && row.id == step.call_id() &&
                   row.rw_counter == step.rw_counter() + 1;
        });
        BOOST_REQUIRE(read != rw_operations.end());
        BOOST_REQUIRE(write != rw_operations.end());
        BOOST_CHECK_EQUAL(read->value, inputs[checked]);
        BOOST_CHECK_EQUAL(write->value, expected[checked]);
        check_clz_step(step, next, *read, *write, checked == 1);
        ++checked;
    }
    BOOST_CHECK_EQUAL(checked, inputs.size());
}
