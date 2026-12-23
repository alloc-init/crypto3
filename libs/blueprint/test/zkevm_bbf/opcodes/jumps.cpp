//---------------------------------------------------------------------------//
// Copyright (c) 2024 Elena Tatuzova <e.tatuzova@nil.foundation>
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

#define BOOST_TEST_MODULE blueprint_plonk_opcodes_test_jumps

#include <array>
#include <numeric>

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

BOOST_AUTO_TEST_CASE(jump) {
    zkevm_opcode_tester opcode_tester;

    l1_size_restrictions max_sizes;

    opcode_tester.push_opcode(zkevm_opcode::PUSH1, 1);
    opcode_tester.push_opcode(zkevm_opcode::PUSH1, 2);
    opcode_tester.push_opcode(zkevm_opcode::PUSH1, 8);
    opcode_tester.push_opcode(zkevm_opcode::JUMP);
    opcode_tester.push_opcode(zkevm_opcode::ADD);
    opcode_tester.push_opcode(zkevm_opcode::JUMPDEST);
    opcode_tester.push_opcode(zkevm_opcode::SUB);
    opcode_tester.push_opcode(zkevm_opcode::STOP);

    max_sizes.max_keccak_blocks = 10;
    max_sizes.max_bytecode = 3000;
    max_sizes.max_mpt = 0;
    max_sizes.max_rw = 500;
    max_sizes.max_copy = 500;
    max_sizes.max_zkevm_rows = 300;
    max_sizes.max_exponentiations = 10;
    max_sizes.max_exp_rows = 100;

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

BOOST_AUTO_TEST_CASE(jumpi) {
    zkevm_opcode_tester opcode_tester;

    l1_size_restrictions max_sizes;

    // SUB opcode should be executed and ADD -- not
    opcode_tester.push_opcode(zkevm_opcode::PUSH1, 1);      // 0
    opcode_tester.push_opcode(zkevm_opcode::PUSH1, 2);      // 2
    opcode_tester.push_opcode(zkevm_opcode::PUSH1, 3);      // 4
    opcode_tester.push_opcode(zkevm_opcode::PUSH1, 0);      // 6 // Condition
    opcode_tester.push_opcode(zkevm_opcode::PUSH1, 123);    // 8 // Address is not important
    opcode_tester.push_opcode(zkevm_opcode::JUMPI);         // 10
    opcode_tester.push_opcode(zkevm_opcode::ADD);           // 11
    opcode_tester.push_opcode(zkevm_opcode::JUMPDEST);      // 12
    opcode_tester.push_opcode(zkevm_opcode::SUB);           // 13
    opcode_tester.push_opcode(zkevm_opcode::PUSH1, 1);      // 0
    opcode_tester.push_opcode(zkevm_opcode::PUSH1, 2);      // 2
    opcode_tester.push_opcode(zkevm_opcode::PUSH1, 3);      // 4
    opcode_tester.push_opcode(zkevm_opcode::PUSH1, 1);      // 14 // Condition
    opcode_tester.push_opcode(zkevm_opcode::PUSH1, 26);     // 16 // Address
    opcode_tester.push_opcode(zkevm_opcode::JUMPI);         // 18
    opcode_tester.push_opcode(zkevm_opcode::ADD);           // 19
    opcode_tester.push_opcode(zkevm_opcode::JUMPDEST);      // 20
    opcode_tester.push_opcode(zkevm_opcode::SUB);           // 21
    // Correct cotract finishing
    opcode_tester.push_opcode(zkevm_opcode::PUSH1, 1);
    opcode_tester.push_opcode(zkevm_opcode::PUSH1, 2);
    opcode_tester.push_opcode(zkevm_opcode::STOP);

    max_sizes.max_keccak_blocks = 10;
    max_sizes.max_bytecode = 3000;
    max_sizes.max_mpt = 0;
    max_sizes.max_rw = 500;
    max_sizes.max_copy = 500;
    max_sizes.max_zkevm_rows = 300;
    max_sizes.max_exponentiations = 10;
    max_sizes.max_exp_rows = 100;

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

BOOST_AUTO_TEST_CASE(small_field_jump_binds_full_target) {
    if (!assign || !should_run_circuit("zkevm-s")) {
        return;
    }

    using value_type = small_field_type::value_type;
    using var = zk::snark::plonk_variable<value_type>;
    using state_type = zkevm_small_field::state_vars<small_field_type, GenerationStage::constraints>;

    auto check_target = [&](zkevm_small_field::opcode_abstract<small_field_type> &opcode, zkevm_opcode opcode_kind,
                            bool taken) {
        const bool conditional = opcode_kind == zkevm_opcode::JUMPI;
        const std::size_t stack_reads = conditional ? 2 : 1;
        const std::size_t gas_cost = conditional ? 10 : 8;
        const std::size_t address_column = conditional ? 16 : 0;
        std::vector<std::size_t> opcode_columns(conditional ? 35 : 16);
        std::iota(opcode_columns.begin(), opcode_columns.end(), 0);

        constexpr std::size_t pc = 3;
        constexpr std::size_t destination = 7;
        constexpr std::size_t gas = 20;
        const auto opcode_number = opcode_to_number(opcode_kind);

        zk::snark::plonk_assignment_table<small_field_type> assignment(opcode_columns.size() + 8, 0, 0, 0);
        context<small_field_type, GenerationStage::assignment> assignment_context(assignment, 3);
        auto opcode_assignment = assignment_context.subcontext(opcode_columns, 1, 1);
        zkevm_state current(1, 0, pc, opcode_number, stack_reads, 0, gas, 0);
        std::vector<zkevm_word_type> stack;
        if (conditional) {
            stack.emplace_back(taken ? 1 : 0);
        }
        stack.emplace_back(destination);
        current.load_stack(stack, stack.size());
        opcode.fill_context(opcode_assignment, current);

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
            assign_state(1, {1, 1, pc, opcode_number, gas, stack_reads, 0, 0}),
            assign_state(2, {1, 1, taken ? destination : pc + 1, opcode_to_number(zkevm_opcode::STOP), gas - gas_cost,
                             0, 0, stack_reads})};
        context<small_field_type, GenerationStage::constraints> constraint_context(assignment.get_description(), 3);
        auto opcode_constraints = constraint_context.subcontext(opcode_columns, 1, 1);
        opcode.fill_context(opcode_constraints, zkevm_small_field::zkevm_state_vars<small_field_type>(states, 1));

        const auto constraints = opcode_constraints.get_constraints();
        const auto accepts_assignment = [&] {
            for (const auto &[rows, expressions] : constraints) {
                for (auto row : rows) {
                    for (const auto &[constraint, name] : expressions) {
                        if (!constraint.evaluate(row, assignment).is_zero()) {
                            return false;
                        }
                    }
                }
            }
            return true;
        };
        BOOST_REQUIRE(accepts_assignment());
        for (std::size_t i = 0; i < 15; ++i) {
            assignment.witness(address_column + i, 1) = 1;
            BOOST_CHECK_EQUAL(accepts_assignment(), !taken);
            assignment.witness(address_column + i, 1) = 0;
        }
    };

    zkevm_small_field::zkevm_jump_operation<small_field_type> jump;
    zkevm_small_field::zkevm_jumpi_operation<small_field_type> jumpi;
    check_target(jump, zkevm_opcode::JUMP, true);
    check_target(jumpi, zkevm_opcode::JUMPI, true);
    check_target(jumpi, zkevm_opcode::JUMPI, false);
}
BOOST_AUTO_TEST_SUITE_END()
