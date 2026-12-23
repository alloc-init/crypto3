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

#define BOOST_TEST_MODULE blueprint_zkevm_bbf_opcodes_mod_ops

#include <algorithm>
#include <array>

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

BOOST_AUTO_TEST_CASE(mod_ops) {
    zkevm_opcode_tester opcode_tester;

    l1_size_restrictions max_sizes;

    opcode_tester.push_opcode(zkevm_opcode::PUSH1, hex_string_to_bytes("0x00"));    // N
    opcode_tester.push_opcode(
        zkevm_opcode::PUSH32,
        hex_string_to_bytes("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"));    // b
    opcode_tester.push_opcode(zkevm_opcode::PUSH1, hex_string_to_bytes("0x02"));                       // a
    opcode_tester.push_opcode(zkevm_opcode::ADDMOD);
    // opcode_tester.push_opcode(zkevm_opcode::PUSH1, hex_string_to_bytes("0x00")); // N
    // opcode_tester.push_opcode(zkevm_opcode::PUSH32,
    // hex_string_to_bytes("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")); // b
    // opcode_tester.push_opcode(zkevm_opcode::PUSH1, hex_string_to_bytes("0x02")); // a
    // opcode_tester.push_opcode(zkevm_opcode::MULMOD);
    opcode_tester.push_opcode(zkevm_opcode::PUSH1, hex_string_to_bytes("0x01"));    // N
    opcode_tester.push_opcode(
        zkevm_opcode::PUSH32,
        hex_string_to_bytes("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"));    // b
    opcode_tester.push_opcode(zkevm_opcode::PUSH1, hex_string_to_bytes("0x02"));                       // a
    opcode_tester.push_opcode(zkevm_opcode::ADDMOD);
    // opcode_tester.push_opcode(zkevm_opcode::PUSH1, hex_string_to_bytes("0x01")); // N
    // opcode_tester.push_opcode(zkevm_opcode::PUSH32,
    // hex_string_to_bytes("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")); // b
    // opcode_tester.push_opcode(zkevm_opcode::PUSH1, hex_string_to_bytes("0x02")); // a
    // opcode_tester.push_opcode(zkevm_opcode::MULMOD);
    opcode_tester.push_opcode(zkevm_opcode::PUSH1, hex_string_to_bytes("0x03"));    // N
    opcode_tester.push_opcode(
        zkevm_opcode::PUSH32,
        hex_string_to_bytes("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"));    // b
    opcode_tester.push_opcode(zkevm_opcode::PUSH1, hex_string_to_bytes("0x02"));                       // a
    opcode_tester.push_opcode(zkevm_opcode::ADDMOD);
    // opcode_tester.push_opcode(zkevm_opcode::PUSH1, hex_string_to_bytes("0x03")); // N
    // opcode_tester.push_opcode(zkevm_opcode::PUSH32,
    // hex_string_to_bytes("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")); // b
    // opcode_tester.push_opcode(zkevm_opcode::PUSH1, hex_string_to_bytes("0x02")); // a
    // opcode_tester.push_opcode(zkevm_opcode::MULMOD);
    opcode_tester.push_opcode(zkevm_opcode::PUSH5, hex_string_to_bytes("0x1234567890"));
    opcode_tester.push_opcode(
        zkevm_opcode::PUSH32,
        hex_string_to_bytes("0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016"));
    opcode_tester.push_opcode(
        zkevm_opcode::PUSH32,
        hex_string_to_bytes("0x12b8f010425938504d73ebc8801e2e0161b70726fb8d3a24da9ff9647225a184"));
    opcode_tester.push_opcode(zkevm_opcode::ADDMOD);
    // opcode_tester.push_opcode(zkevm_opcode::PUSH5, hex_string_to_bytes("0x1234567890"));
    // opcode_tester.push_opcode(zkevm_opcode::PUSH32,
    // hex_string_to_bytes("0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016"));
    // opcode_tester.push_opcode(zkevm_opcode::PUSH32,
    // hex_string_to_bytes("0x12b8f010425938504d73ebc8801e2e0161b70726fb8d3a24da9ff9647225a184"));
    // opcode_tester.push_opcode(zkevm_opcode::MULMOD);
    opcode_tester.push_opcode(
        zkevm_opcode::PUSH32,
        hex_string_to_bytes("0xFb70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016"));
    opcode_tester.push_opcode(
        zkevm_opcode::PUSH32,
        hex_string_to_bytes("0xFb70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016"));
    opcode_tester.push_opcode(
        zkevm_opcode::PUSH32,
        hex_string_to_bytes("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"));
    opcode_tester.push_opcode(zkevm_opcode::ADDMOD);
    opcode_tester.push_opcode(
        zkevm_opcode::PUSH32,
        hex_string_to_bytes("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"));
    opcode_tester.push_opcode(
        zkevm_opcode::PUSH32,
        hex_string_to_bytes("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"));
    opcode_tester.push_opcode(
        zkevm_opcode::PUSH32,
        hex_string_to_bytes("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"));
    opcode_tester.push_opcode(zkevm_opcode::ADDMOD);
    // opcode_tester.push_opcode(zkevm_opcode::PUSH32,
    // hex_string_to_bytes("0xFb70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016"));
    // opcode_tester.push_opcode(zkevm_opcode::PUSH32,
    // hex_string_to_bytes("0xFb70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016"));
    // opcode_tester.push_opcode(zkevm_opcode::PUSH32,
    // hex_string_to_bytes("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"));
    // opcode_tester.push_opcode(zkevm_opcode::MULMOD);
    opcode_tester.push_opcode(
        zkevm_opcode::PUSH32,
        hex_string_to_bytes("0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016"));
    opcode_tester.push_opcode(zkevm_opcode::PUSH5, hex_string_to_bytes("0x1234567890"));
    opcode_tester.push_opcode(zkevm_opcode::PUSH5, hex_string_to_bytes("0x6789012345"));
    opcode_tester.push_opcode(zkevm_opcode::ADDMOD);
    // opcode_tester.push_opcode(zkevm_opcode::PUSH32,
    // hex_string_to_bytes("0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016"));
    // opcode_tester.push_opcode(zkevm_opcode::PUSH5, hex_string_to_bytes("0x1234567890"));
    // opcode_tester.push_opcode(zkevm_opcode::PUSH5, hex_string_to_bytes("0x6789012345"));
    // opcode_tester.push_opcode(zkevm_opcode::MULMOD);
    // opcode_tester.push_opcode(zkevm_opcode::PUSH32,
    // hex_string_to_bytes("0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016"));
    // opcode_tester.push_opcode(zkevm_opcode::PUSH32,
    // hex_string_to_bytes("0xfffffffffffffffffffffffffffffffffffffff"));
    // opcode_tester.push_opcode(zkevm_opcode::PUSH32,
    // hex_string_to_bytes("0x200000000000000000000000000000123456788e"));
    // opcode_tester.push_opcode(zkevm_opcode::MULMOD);
    // opcode_tester.push_opcode(zkevm_opcode::PUSH32,
    // hex_string_to_bytes("0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016"));
    // opcode_tester.push_opcode(zkevm_opcode::PUSH32,
    // hex_string_to_bytes("0xfffffffffffffffffffffffffffffffffffffff"));
    // opcode_tester.push_opcode(zkevm_opcode::PUSH32,
    // hex_string_to_bytes("0x200000000000000000000000000000123456788e"));
    // opcode_tester.push_opcode(zkevm_opcode::MULMOD);
    opcode_tester.push_opcode(zkevm_opcode::PUSH16, hex_string_to_bytes("0xffffffffffffffffffffffffffffffff"));    // N
    opcode_tester.push_opcode(
        zkevm_opcode::PUSH32,
        hex_string_to_bytes("0xfffffffffffffffffffffffffffffffeffffffffffffffffffffffffffffffff"));    // b
    opcode_tester.push_opcode(
        zkevm_opcode::PUSH32,
        hex_string_to_bytes("0xffffffffffffffffffffffffffffffff00000000000000000000000000000000"));    // a
    opcode_tester.push_opcode(zkevm_opcode::ADDMOD);
    opcode_tester.push_opcode(zkevm_opcode::PUSH16, hex_string_to_bytes("0x2"));    // N
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, hex_string_to_bytes("0x5"));    // b
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, hex_string_to_bytes("0x5"));    // a
    opcode_tester.push_opcode(zkevm_opcode::ADDMOD);
    opcode_tester.push_opcode(zkevm_opcode::PUSH16, hex_string_to_bytes("0x3"));        // N
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, hex_string_to_bytes("0x10000"));    // b
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, hex_string_to_bytes("0x0"));        // a
    opcode_tester.push_opcode(zkevm_opcode::ADDMOD);
    opcode_tester.push_opcode(zkevm_opcode::PUSH1, zkevm_word_type(7));
    opcode_tester.push_opcode(zkevm_opcode::PUSH1, zkevm_word_type(6));
    opcode_tester.push_opcode(zkevm_opcode::PUSH1, zkevm_word_type(5));
    opcode_tester.push_opcode(zkevm_opcode::MULMOD);
    opcode_tester.push_opcode(zkevm_opcode::STOP);

    max_sizes.max_exp_rows = 500;
    max_sizes.max_exponentiations = 50;
    max_sizes.max_keccak_blocks = 10;
    max_sizes.max_bytecode = 3000;
    max_sizes.max_mpt = 0;
    max_sizes.max_rw = 500;
    max_sizes.max_copy = 500;
    max_sizes.max_zkevm_rows = 300;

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

struct modular_opcode_fixture : zkEVMOpcodeTestFixture {
    template<std::size_t N>
    void check_modular_opcode(zkevm_opcode opcode, const std::string &name,
                              const std::array<std::array<zkevm_word_type, 4>, N> &cases, std::size_t corrupt_case,
                              zkevm_word_type incorrect_result) {
        if (!should_run_circuit("zkevm-s")) {
            return;
        }

        zkevm_opcode_tester opcode_tester;
        for (const auto &operands : cases) {
            opcode_tester.push_opcode(zkevm_opcode::PUSH32, operands[2]);
            opcode_tester.push_opcode(zkevm_opcode::PUSH32, operands[1]);
            opcode_tester.push_opcode(zkevm_opcode::PUSH32, operands[0]);
            opcode_tester.push_opcode(opcode);
        }
        opcode_tester.push_opcode(zkevm_opcode::STOP);

        opcode_tester_block_loader loader(opcode_tester);
        zkevm_basic_input_generator circuit_inputs((abstract_block_loader *)(&loader));
        BOOST_REQUIRE(circuit_inputs.get_execution_status());

        const auto states = circuit_inputs.zkevm_states();
        const auto rw_operations = circuit_inputs.short_rw_operations();
        std::size_t case_index = 0;
        std::size_t result_to_corrupt = rw_operations.size();
        for (const auto &state : states) {
            if (state.opcode() != opcode_to_number(opcode)) {
                continue;
            }
            BOOST_REQUIRE_LT(case_index, cases.size());
            const auto result = std::find_if(rw_operations.begin(), rw_operations.end(), [&](const auto &operation) {
                return operation.op == rw_operation_type::stack && operation.is_write &&
                       operation.id == state.call_id() && operation.address == state.stack_size() - 3 &&
                       operation.rw_counter == state.rw_counter() + 3;
            });
            BOOST_REQUIRE(result != rw_operations.end());
            BOOST_CHECK_EQUAL(result->value, cases[case_index][3]);
            if (case_index == corrupt_case) {
                result_to_corrupt = result - rw_operations.begin();
            }
            ++case_index;
        }
        BOOST_REQUIRE_EQUAL(case_index, cases.size());

        if (!assign) {
            return;
        }
        using zkevm = zkevm_small_field::zkevm<small_field_type, GenerationStage::assignment>;
        zkevm::input_type input {};
        input.rlc_challenge = 7;
        input.bytecodes = circuit_inputs.bytecodes();
        input.rw_operations = rw_operations;
        input.copy_events = circuit_inputs.copy_events();
        input.zkevm_states = states;
        input.state_operations = circuit_inputs.state_operations();

        const l1_size_restrictions limits {};
        const std::size_t max_bytecode = opcode_tester.get_bytecode().size() + 2;
        auto circuit_satisfied = [&](const std::string &circuit_name) {
            return test_bbf_component<small_field_type, zkevm_small_field::zkevm>(
                circuit_name, {}, input, std::size_t(224), limits.max_copy_events, limits.instances_rw_8,
                limits.instances_rw_256, std::size_t(0), max_bytecode, limits.max_state);
        };
        BOOST_REQUIRE(circuit_satisfied(name));
        if (check_satisfiability) {
            BOOST_REQUIRE_LT(result_to_corrupt, input.rw_operations.size());
            input.rw_operations[result_to_corrupt].value = incorrect_result;
            BOOST_CHECK(!circuit_satisfied(name + "-invalid-result"));
        }
    }
};

BOOST_FIXTURE_TEST_CASE(mulmod_small_field, modular_opcode_fixture) {
    const zkevm_word_type mask = 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff_cppui_modular256;
    const auto high_bit = zkevm_word_type(1) << 255;
    constexpr std::size_t wide_product_case = 3;
    // Both operands, modulus, expected result.
    const std::array<std::array<zkevm_word_type, 4>, 9> cases = {{
        {mask, mask, 0, 0},
        {mask, mask, 1, 0},
        {mask, mask, 2, 1},
        {mask, mask, mask, 0},
        {mask, mask, mask - 1, 1},
        {mask, mask, high_bit, 1},
        {mask, 2, 7, 2},
        {0, mask, mask, 0},
        {7, 11, 13, 12},
    }};

    // Truncating the maximal product to 256 bits would give one instead of zero.
    check_modular_opcode(zkevm_opcode::MULMOD, "mulmod-s", cases, wide_product_case, 1);
}

BOOST_FIXTURE_TEST_CASE(addmod_small_field, modular_opcode_fixture) {
    const zkevm_word_type mask = neg_one;
    const auto high_bit = zkevm_word_type(1) << 255;
    const std::array<std::array<zkevm_word_type, 4>, 8> cases = {{
        {mask, mask, 0, 0},
        {mask, mask, 1, 0},
        {mask, 1, mask, 1},
        {mask, mask, mask - 1, 2},
        {mask, mask, high_bit, high_bit - 2},
        {mask, mask, 3, 0},
        {0, 0, mask, 0},
        {9, 8, 7, 3},
    }};
    // Truncating mask + 1 would give zero instead of one.
    check_modular_opcode(zkevm_opcode::ADDMOD, "addmod-s", cases, 2, 0);
}
BOOST_AUTO_TEST_SUITE_END()
