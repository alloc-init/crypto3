//---------------------------------------------------------------------------//
// Copyright (c) 2025 Valeh Farzaliyev <estoniaa@nil.foundation>
//
// MIT License
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.
//---------------------------------------------------------------------------//

#define BOOST_TEST_MODULE blueprint_plonk_opcodes_test_gas

#include <array>
#include <stdexcept>

#include <boost/assert.hpp>
#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/curves/alt_bn128.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/alt_bn128.hpp>
#include <nil/crypto3/algebra/fields/babybear/base_field.hpp>
#include <nil/crypto3/algebra/random_element.hpp>

#include <nil/crypto3/hash/algorithm/hash.hpp>
#include <nil/crypto3/hash/sha2.hpp>
#include <nil/crypto3/hash/keccak.hpp>

#include "./opcode_test_fixture.hpp"

using namespace nil::crypto3;
using namespace nil::blueprint::bbf;

// Remember that in production sizes should be preset.
// Here they are different for different tests just for fast and easy testing
BOOST_GLOBAL_FIXTURE(zkEVMGlobalFixture);
BOOST_FIXTURE_TEST_SUITE(zkevm_opcode_test_suite, zkEVMOpcodeTestFixture)
using big_field_type = typename nil::crypto3::algebra::curves::alt_bn128_254::scalar_field_type;
using small_field_type = typename algebra::fields::babybear;

BOOST_AUTO_TEST_CASE(gas) {
    zkevm_opcode_tester opcode_tester;

    l1_size_restrictions max_sizes;

    opcode_tester.push_opcode(zkevm_opcode::GAS);
    opcode_tester.push_opcode(zkevm_opcode::PUSH4, hex_string_to_bytes("0x01c9c37e"));
    opcode_tester.push_opcode(zkevm_opcode::GAS);
    opcode_tester.push_opcode(zkevm_opcode::SUB);
    opcode_tester.push_opcode(zkevm_opcode::GAS);
    opcode_tester.push_opcode(zkevm_opcode::ISZERO);
    opcode_tester.push_opcode(zkevm_opcode::GAS);
    opcode_tester.push_opcode(zkevm_opcode::STOP);

    max_sizes.max_keccak_blocks = 10;
    max_sizes.max_bytecode = 3000;
    max_sizes.max_mpt = 0;
    max_sizes.max_rw = 500;
    max_sizes.max_copy = 500;
    max_sizes.max_zkevm_rows = 100;
    max_sizes.max_exp_rows = 500;
    max_sizes.max_exponentiations = 50;

    if (circuits_to_run.empty()) {
        circuits_to_run.insert("zkevm");
        circuits_to_run.insert("zkevm-wide");
        circuits_to_run.insert("rw");
        circuits_to_run.insert("bytecode");
        circuits_to_run.insert("copy");
        circuits_to_run.insert("bytecode-s");
        circuits_to_run.insert("rw-s");
        circuits_to_run.insert("copy-s");
        circuits_to_run.insert("zkevm-s");
    }
    complex_opcode_test<big_field_type, small_field_type>(opcode_tester, max_sizes);
}

BOOST_AUTO_TEST_CASE(gas_pushes_remaining_gas) {
    if (!assign || !should_run_circuit("zkevm-s")) {
        return;
    }

    using value_type = small_field_type::value_type;
    using var = zk::snark::plonk_variable<value_type>;
    using state_type = zkevm_small_field::state_vars<small_field_type, GenerationStage::constraints>;
    const auto gas_opcode = opcode_to_number(zkevm_opcode::GAS);
    const auto opcode = zkevm_small_field::get_opcode_implementations<small_field_type>().at(zkevm_opcode::GAS);

    for (const std::size_t gas : {std::size_t(2), MAX_ZKEVM_GAS_BOUND - 1}) {
        const std::size_t stack_size = gas == 2 ? 0 : 1023;
        const std::vector<std::size_t> opcode_columns = {0, 1, 2, 3, 4};
        zk::snark::plonk_assignment_table<small_field_type> assignment(13, 0, 0, 0);
        context<small_field_type, GenerationStage::assignment> assignment_context(assignment, 3);
        auto opcode_assignment = assignment_context.subcontext(opcode_columns, 1, 1);
        opcode->fill_context(opcode_assignment, zkevm_state(1, 0, 7, gas_opcode, stack_size, 64, gas, 5));

        auto assign_state = [&](std::size_t row, const std::array<value_type, 8> &values) {
            std::array<state_type::TYPE, 8> cells;
            for (std::size_t i = 0; i < values.size(); ++i) {
                const auto column = opcode_columns.size() + i;
                assignment.witness(column, row) = values[i];
                cells[i] = var(column, row, false, var::column_type::witness);
            }
            return state_type {cells[0], cells[1], cells[2], cells[3], cells[4], cells[5], cells[6], cells[7]};
        };

        const std::vector<state_type> states = {
            {},
            assign_state(1, {1, 1, 7, gas_opcode, gas, stack_size, 64, 5}),
            assign_state(2, {1, 1, 8, opcode_to_number(zkevm_opcode::STOP), gas - 2, stack_size + 1, 64, 6})};
        context<small_field_type, GenerationStage::constraints> constraint_context(assignment.get_description(), 3);
        auto opcode_constraints = constraint_context.subcontext(opcode_columns, 1, 1);
        opcode->fill_context(opcode_constraints, zkevm_small_field::zkevm_state_vars<small_field_type>(states, 1));

        const auto constraints_hold = [&]() {
            for (const auto &[rows, constraints] : opcode_constraints.get_constraints()) {
                for (auto row : rows) {
                    for (const auto &[constraint, name] : constraints) {
                        if (!constraint.evaluate(row, assignment).is_zero()) {
                            return false;
                        }
                    }
                }
            }
            return true;
        };
        BOOST_CHECK(constraints_hold());

        const auto lookups = opcode_constraints.get_lookup_constraints();
        BOOST_REQUIRE_EQUAL(lookups.size(), 1);
        const auto &[rows, entries] = *lookups.begin();
        BOOST_REQUIRE_EQUAL(entries.size(), 1);
        const auto &[table, lookup] = entries.front();
        BOOST_CHECK_EQUAL(table, "zkevm_rw_256");

        std::vector<value_type> expected = {std::size_t(rw_operation_type::stack), 1, stack_size, 5, 1};
        for (auto chunk : nil::blueprint::w_to_16(zkevm_word_type(gas - 2))) {
            expected.emplace_back(chunk);
        }
        BOOST_REQUIRE_EQUAL(lookup.size(), expected.size());
        for (auto row : rows) {
            for (std::size_t i = 0; i < expected.size(); ++i) {
                BOOST_CHECK_EQUAL(lookup[i].evaluate(row, assignment), expected[i]);
            }
        }

        // The successor cannot retain the pre-charge gas.
        assignment.witness(opcode_columns.size() + 4, 2) = gas;
        BOOST_CHECK(!constraints_hold());
    }

    zk::snark::plonk_assignment_table<small_field_type> assignment(5, 0, 0, 0);
    context<small_field_type, GenerationStage::assignment> assignment_context(assignment, 1);
    BOOST_CHECK_THROW(opcode->fill_context(assignment_context, zkevm_state(1, 0, 7, gas_opcode, 0, 64, 1, 5)),
                      std::out_of_range);
    BOOST_CHECK_THROW(opcode->fill_context(assignment_context, zkevm_state(1, 0, 7, gas_opcode, 1024, 64, 2, 5)),
                      std::out_of_range);
}
BOOST_AUTO_TEST_SUITE_END()
