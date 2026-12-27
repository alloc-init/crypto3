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

#define BOOST_TEST_MODULE blueprint_plonk_opcodes_test_pushx

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <vector>

#include <boost/assert.hpp>
#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/curves/alt_bn128.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/alt_bn128.hpp>
#include <nil/crypto3/algebra/fields/babybear/base_field.hpp>
#include <nil/crypto3/algebra/random_element.hpp>

#include <nil/crypto3/hash/algorithm/hash.hpp>
#include <nil/crypto3/hash/sha2.hpp>
#include <nil/crypto3/hash/keccak.hpp>

#include <nil/blueprint/zkevm_bbf/types/evm_execution_protocol.hpp>

#include "./opcode_test_fixture.hpp"

using namespace nil::crypto3;
using namespace nil::blueprint::bbf;

BOOST_GLOBAL_FIXTURE(zkEVMGlobalFixture);
BOOST_FIXTURE_TEST_SUITE(zkevm_opcode_bbf_test_suite, zkEVMOpcodeTestFixture)
using big_field_type = typename nil::crypto3::algebra::curves::alt_bn128_254::scalar_field_type;
using small_field_type = typename algebra::fields::babybear;

BOOST_AUTO_TEST_CASE(stack_family_dispatch_across_fields) {
    const auto big = zkevm_big_field::get_opcode_implementations<big_field_type>();
    const auto small = zkevm_small_field::get_opcode_implementations<small_field_type>();
    const auto &selectors = zkevm_big_field::get_opcode_selector_list<big_field_type>();
    for (std::size_t byte = 0x5f; byte <= 0x9f; ++byte) {
        const auto opcode = opcode_from_number(byte);
        BOOST_REQUIRE(big.count(opcode));
        BOOST_REQUIRE(small.count(opcode));
        BOOST_CHECK(selectors.at(zkevm_big_field::opcode_selector_index<big_field_type>(byte)) == opcode);
        BOOST_CHECK(execution_opcode_available(evm_execution_protocol::nil_evmpp, byte));
        BOOST_CHECK_EQUAL(execution_opcode_available(evm_execution_protocol::ethereum_paris, byte), byte != 0x5f);
    }

    zkevm_opcode_tester program;
    std::vector<zkevm_word_type> stack;
    struct stack_access {
        std::size_t address;
        bool write;
        zkevm_word_type value;
    };
    std::vector<stack_access> expected;
    for (std::size_t width = 0; width <= 32; ++width) {
        std::vector<std::uint8_t> bytes;
        zkevm_word_type word = 0;
        for (std::size_t i = 0; i < width; ++i) {
            const auto byte = static_cast<std::uint8_t>(0x80 + ((width + 3 * i) % 128));
            bytes.push_back(byte);
            word = (word << 8) | byte;
        }
        program.push_opcode(opcode_from_number(0x5f + width), bytes);
        expected.push_back({stack.size(), true, word});
        stack.push_back(word);
    }
    for (std::size_t depth = 1; depth <= 16; ++depth) {
        program.push_opcode(opcode_from_number(0x8f + depth));
        const auto top = stack.size() - 1;
        const auto other = top - depth;
        expected.push_back({top, false, stack[top]});
        expected.push_back({other, false, stack[other]});
        std::swap(stack[top], stack[other]);
        expected.push_back({other, true, stack[other]});
        expected.push_back({top, true, stack[top]});

        program.push_opcode(opcode_from_number(0x7f + depth));
        const auto source = stack.size() - depth;
        expected.push_back({source, false, stack[source]});
        expected.push_back({stack.size(), true, stack[source]});
        // Discard the duplicate so every SWAP exchanges distinct words.
        program.push_opcode(zkevm_opcode::POP);
    }
    program.push_opcode(zkevm_opcode::STOP);

    opcode_tester_block_loader loader(program);
    zkevm_basic_input_generator trace((abstract_block_loader *)&loader);
    BOOST_REQUIRE(trace.get_execution_status());
    std::vector<short_rw_operation> accesses;
    for (const auto &row : trace.short_rw_operations()) {
        if (row.op == rw_operation_type::stack)
            accesses.push_back(row);
    }
    std::sort(
        accesses.begin(), accesses.end(), [](const auto &a, const auto &b) { return a.rw_counter < b.rw_counter; });
    BOOST_REQUIRE_EQUAL(accesses.size(), expected.size());
    for (std::size_t i = 0; i < accesses.size(); ++i) {
        BOOST_TEST_CONTEXT("stack access " << i) {
            BOOST_CHECK_EQUAL(accesses[i].rw_counter, accesses.front().rw_counter + i);
            BOOST_CHECK_EQUAL(accesses[i].address, expected[i].address);
            BOOST_CHECK_EQUAL(accesses[i].is_write, expected[i].write);
            BOOST_CHECK_EQUAL(accesses[i].value, expected[i].value);
        }
    }

    l1_size_restrictions sizes {};
    sizes.max_zkevm_rows = 256;
    sizes.max_bytecode = 640;
    sizes.max_rw = 256;
    sizes.max_copy = 64;
    sizes.max_exponentiations = 4;
    sizes.max_state = 64;
    if (circuits_to_run.empty())
        circuits_to_run = {"zkevm", "zkevm-wide", "zkevm-s"};
    complex_opcode_test<big_field_type, small_field_type>(program, sizes);
}

BOOST_AUTO_TEST_CASE(pushx_strings) {
    zkevm_opcode_tester opcode_tester;

    opcode_tester.push_opcode(zkevm_opcode::PUSH0);
    opcode_tester.push_opcode(zkevm_opcode::PUSH1, hex_string_to_bytes("0x12"));
    opcode_tester.push_opcode(zkevm_opcode::PUSH2, hex_string_to_bytes("0x1234"));
    opcode_tester.push_opcode(zkevm_opcode::PUSH3, hex_string_to_bytes("0x123456"));
    opcode_tester.push_opcode(zkevm_opcode::PUSH4, hex_string_to_bytes("0x12345678"));
    opcode_tester.push_opcode(zkevm_opcode::PUSH5, hex_string_to_bytes("0x1b70726fb8"));
    opcode_tester.push_opcode(zkevm_opcode::PUSH6, hex_string_to_bytes("0x1b70726fb8d3"));
    opcode_tester.push_opcode(zkevm_opcode::PUSH7, hex_string_to_bytes("0x1b70726fb8d3a2"));
    opcode_tester.push_opcode(zkevm_opcode::PUSH8, hex_string_to_bytes("0x1b70726fb8d3a24d"));
    opcode_tester.push_opcode(zkevm_opcode::PUSH9, hex_string_to_bytes("0x1b70726fb8d3a24da9"));
    opcode_tester.push_opcode(zkevm_opcode::PUSH10, hex_string_to_bytes("0x1b70726fb8d3a24da9ff"));
    opcode_tester.push_opcode(zkevm_opcode::PUSH11, hex_string_to_bytes("0x1b70726fb8d3a24da9ff96"));
    opcode_tester.push_opcode(zkevm_opcode::PUSH12, hex_string_to_bytes("0x1b70726fb8d3a24da9ff9647"));
    opcode_tester.push_opcode(zkevm_opcode::PUSH13, hex_string_to_bytes("0x1b70726fb8d3a24da9ff964722"));
    opcode_tester.push_opcode(zkevm_opcode::PUSH14, hex_string_to_bytes("0x1b70726fb8d3a24da9ff9647225a"));
    opcode_tester.push_opcode(zkevm_opcode::PUSH15, hex_string_to_bytes("0x1b70726fb8d3a24da9ff9647225a18"));
    opcode_tester.push_opcode(zkevm_opcode::PUSH16, hex_string_to_bytes("0x1b70726fb8d3a24da9ff9647225a1841"));
    opcode_tester.push_opcode(zkevm_opcode::PUSH17, hex_string_to_bytes("0x1b70726fb8d3a24da9ff9647225a18412b"));
    opcode_tester.push_opcode(zkevm_opcode::PUSH18, hex_string_to_bytes("0x1b70726fb8d3a24da9ff9647225a18412b8f"));
    opcode_tester.push_opcode(zkevm_opcode::PUSH19, hex_string_to_bytes("0x1b70726fb8d3a24da9ff9647225a18412b8f01"));
    opcode_tester.push_opcode(zkevm_opcode::PUSH20, hex_string_to_bytes("0x1b70726fb8d3a24da9ff9647225a18412b8f0104"));
    opcode_tester.push_opcode(zkevm_opcode::PUSH21,
                              hex_string_to_bytes("0x1b70726fb8d3a24da9ff9647225a18412b8f010425"));
    opcode_tester.push_opcode(zkevm_opcode::PUSH22,
                              hex_string_to_bytes("0x1b70726fb8d3a24da9ff9647225a18412b8f01042593"));
    opcode_tester.push_opcode(zkevm_opcode::PUSH23,
                              hex_string_to_bytes("0x1b70726fb8d3a24da9ff9647225a18412b8f0104259385"));
    opcode_tester.push_opcode(zkevm_opcode::PUSH24,
                              hex_string_to_bytes("0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504"));
    opcode_tester.push_opcode(zkevm_opcode::PUSH25,
                              hex_string_to_bytes("0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d7"));
    opcode_tester.push_opcode(zkevm_opcode::PUSH26,
                              hex_string_to_bytes("0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73e"));
    opcode_tester.push_opcode(zkevm_opcode::PUSH27,
                              hex_string_to_bytes("0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc"));
    opcode_tester.push_opcode(zkevm_opcode::PUSH28,
                              hex_string_to_bytes("0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc88"));
    opcode_tester.push_opcode(zkevm_opcode::PUSH29,
                              hex_string_to_bytes("0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801"));
    opcode_tester.push_opcode(zkevm_opcode::PUSH30,
                              hex_string_to_bytes("0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2"));
    opcode_tester.push_opcode(zkevm_opcode::PUSH31,
                              hex_string_to_bytes("0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e0"));
    opcode_tester.push_opcode(
        zkevm_opcode::PUSH32,
        hex_string_to_bytes("0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016"));

    l1_size_restrictions max_sizes;

    max_sizes.max_keccak_blocks = 20;
    max_sizes.max_bytecode = 3000;
    max_sizes.max_mpt = 0;
    max_sizes.max_rw = 500;
    max_sizes.max_copy = 500;
    max_sizes.max_zkevm_rows = 100;
    max_sizes.max_exponentiations = 50;
    max_sizes.max_exp_rows = 100;

    complex_opcode_test<big_field_type, small_field_type>(opcode_tester, max_sizes);
}

BOOST_AUTO_TEST_CASE(pushx) {
    zkevm_opcode_tester opcode_tester;

    opcode_tester.push_opcode(zkevm_opcode::PUSH0);
    opcode_tester.push_opcode(zkevm_opcode::PUSH1, 0x12_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH2, 0x1234_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH3, 0x123456_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH4, 0x12345678_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH5, 0x1b70726fb8_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH6, 0x1b70726fb8d3_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH7, 0x1b70726fb8d3a2_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH8, 0x1b70726fb8d3a24d_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH9, 0x1b70726fb8d3a24da9_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH10, 0x1b70726fb8d3a24da9ff_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH11, 0x1b70726fb8d3a24da9ff96_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH12, 0x1b70726fb8d3a24da9ff9647_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH13, 0x1b70726fb8d3a24da9ff964722_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH14, 0x1b70726fb8d3a24da9ff9647225a_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH15, 0x1b70726fb8d3a24da9ff9647225a18_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH16, 0x1b70726fb8d3a24da9ff9647225a1841_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH17, 0x1b70726fb8d3a24da9ff9647225a18412b_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH18, 0x1b70726fb8d3a24da9ff9647225a18412b8f_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH19, 0x1b70726fb8d3a24da9ff9647225a18412b8f01_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH20, 0x1b70726fb8d3a24da9ff9647225a18412b8f0104_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH21, 0x1b70726fb8d3a24da9ff9647225a18412b8f010425_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH22, 0x1b70726fb8d3a24da9ff9647225a18412b8f01042593_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH23, 0x1b70726fb8d3a24da9ff9647225a18412b8f0104259385_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH24,
                              0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH25,
                              0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d7_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH26,
                              0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73e_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH27,
                              0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH28,
                              0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc88_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH29,
                              0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH30,
                              0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH31,
                              0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e0_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);

    l1_size_restrictions max_sizes;

    max_sizes.max_keccak_blocks = 20;
    max_sizes.max_bytecode = 3000;
    max_sizes.max_mpt = 0;
    max_sizes.max_rw = 500;
    max_sizes.max_copy = 500;
    max_sizes.max_zkevm_rows = 100;
    max_sizes.max_exponentiations = 50;
    max_sizes.max_exp_rows = 100;

    if (circuits_to_run.empty()) {
        circuits_to_run.insert("zkevm");
        circuits_to_run.insert("zkevm-wide");
        circuits_to_run.insert("rw");
        circuits_to_run.insert("bytecode");
        circuits_to_run.insert("copy");
        circuits_to_run.insert("bytecode-s");
        circuits_to_run.insert("rw-s");
        circuits_to_run.insert("zkevm-s");
        circuits_to_run.insert("copy-s");
    }
    complex_opcode_test<big_field_type, small_field_type>(opcode_tester, max_sizes);
}
BOOST_AUTO_TEST_SUITE_END()
