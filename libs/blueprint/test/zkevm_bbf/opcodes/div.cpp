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

#define BOOST_TEST_MODULE blueprint_plonk_opcodes_test_div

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
BOOST_AUTO_TEST_CASE(divs) {
    zkevm_opcode_tester opcode_tester;

    l1_size_restrictions max_sizes;

    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::DIV);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::MOD);
    // opcode_tester.push_opcode(
    //     zkevm_opcode::PUSH32,
    //     0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff_cppui_modular256);
    // opcode_tester.push_opcode(
    //     zkevm_opcode::PUSH32,
    //     0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff_cppui_modular256);
    // opcode_tester.push_opcode(zkevm_opcode::SDIV);
    // opcode_tester.push_opcode(
    //     zkevm_opcode::PUSH32,
    //     0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff_cppui_modular256);
    // opcode_tester.push_opcode(
    //     zkevm_opcode::PUSH32,
    //     0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff_cppui_modular256);
    // opcode_tester.push_opcode(zkevm_opcode::SMOD);

    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 1234567890);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::DIV);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 1234567890);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::MOD);
    // opcode_tester.push_opcode(zkevm_opcode::PUSH32, 1234567890);
    // opcode_tester.push_opcode(
    //     zkevm_opcode::PUSH32,
    //     0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    // opcode_tester.push_opcode(zkevm_opcode::SDIV);
    // opcode_tester.push_opcode(zkevm_opcode::PUSH32, 1234567890);
    // opcode_tester.push_opcode(
    //     zkevm_opcode::PUSH32,
    //     0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    // opcode_tester.push_opcode(zkevm_opcode::SMOD);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0xFb70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0xFb70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::DIV);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0xFb70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0xFb70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::MOD);
    // opcode_tester.push_opcode(
    //     zkevm_opcode::PUSH32,
    //     0xFb70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    // opcode_tester.push_opcode(
    //     zkevm_opcode::PUSH32,
    //     0xFb70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    // opcode_tester.push_opcode(zkevm_opcode::SDIV);
    // opcode_tester.push_opcode(
    //     zkevm_opcode::PUSH32,
    //     0xFb70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    // opcode_tester.push_opcode(
    //     zkevm_opcode::PUSH32,
    //     0xFb70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    // opcode_tester.push_opcode(zkevm_opcode::SMOD);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 1234567890);
    opcode_tester.push_opcode(zkevm_opcode::DIV);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 1234567890);
    opcode_tester.push_opcode(zkevm_opcode::DIV);
    // opcode_tester.push_opcode(
    //     zkevm_opcode::PUSH32,
    //     0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    // opcode_tester.push_opcode(zkevm_opcode::PUSH32, 1234567890);
    // opcode_tester.push_opcode(zkevm_opcode::SDIV);
    // opcode_tester.push_opcode(
    //     zkevm_opcode::PUSH32,
    //     0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    // opcode_tester.push_opcode(zkevm_opcode::PUSH32, 1234567890);
    // opcode_tester.push_opcode(zkevm_opcode::SMOD);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 0);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 1234567890);
    opcode_tester.push_opcode(zkevm_opcode::DIV);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 0);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 1234567890);
    opcode_tester.push_opcode(zkevm_opcode::DIV);
    // opcode_tester.push_opcode(zkevm_opcode::PUSH32, 0);
    // opcode_tester.push_opcode(zkevm_opcode::PUSH32, 1234567890);
    // opcode_tester.push_opcode(zkevm_opcode::SDIV);
    // opcode_tester.push_opcode(zkevm_opcode::PUSH32, 0);
    // opcode_tester.push_opcode(zkevm_opcode::PUSH32, 1234567890);
    // opcode_tester.push_opcode(zkevm_opcode::SMOD);
    // below is the overflow case for signed division
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x8000000000000000000000000000000000000000000000000000000000000000_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::DIV);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x8000000000000000000000000000000000000000000000000000000000000000_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::DIV);
    // opcode_tester.push_opcode(
    //     zkevm_opcode::PUSH32,
    //     0x8000000000000000000000000000000000000000000000000000000000000000_cppui_modular256);
    // opcode_tester.push_opcode(
    //     zkevm_opcode::PUSH32,
    //     0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff_cppui_modular256);
    // opcode_tester.push_opcode(zkevm_opcode::SDIV);
    // opcode_tester.push_opcode(
    //     zkevm_opcode::PUSH32,
    //     0x8000000000000000000000000000000000000000000000000000000000000000_cppui_modular256);
    // opcode_tester.push_opcode(
    //     zkevm_opcode::PUSH32,
    //     0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff_cppui_modular256);
    // opcode_tester.push_opcode(zkevm_opcode::SMOD);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 0x1_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 0x51a1ceb83b83f1985a81c295d1ff28afef186e02_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::DIV);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 0x1_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 0x51a1ceb83b83f1985a81c295d1ff28afef186e02_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::MOD);

    const zkevm_word_type mask = 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff_cppui_modular256;
    const auto high_bit = zkevm_word_type(1) << 255;
    // Dividend, divisor, quotient, remainder.
    const std::array<std::array<zkevm_word_type, 4>, 6> cases = {{
        {mask, 0, 0, 0},
        {mask, 1, mask, 0},
        {mask, 2, high_bit - 1, 1},
        {mask, high_bit, 1, high_bit - 1},
        {high_bit, mask, 0, high_bit},
        {mask, mask, 1, 0},
    }};

    for (const auto &[dividend, divisor, expected_quotient, expected_remainder] : cases) {
        const auto [quotient, remainder] = eth_div(dividend, divisor);
        BOOST_CHECK_EQUAL(quotient, expected_quotient);
        BOOST_CHECK_EQUAL(remainder, expected_remainder);
        for (auto opcode : {zkevm_opcode::DIV, zkevm_opcode::MOD}) {
            opcode_tester.push_opcode(zkevm_opcode::PUSH32, divisor);
            opcode_tester.push_opcode(zkevm_opcode::PUSH32, dividend);
            opcode_tester.push_opcode(opcode);
        }
    }
    opcode_tester.push_opcode(zkevm_opcode::STOP);

    max_sizes.max_keccak_blocks = 50;
    max_sizes.max_bytecode = 3000;
    max_sizes.max_mpt = 0;
    max_sizes.max_rw = 500;
    max_sizes.max_copy = 500;
    max_sizes.max_zkevm_rows = 600;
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

BOOST_AUTO_TEST_CASE(signed_divs) {
    if (!should_run_circuit("zkevm-s")) {
        return;
    }
    circuits_to_run = {"zkevm-s"};

    const zkevm_word_type mask = 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff_cppui_modular256;
    const auto negative = [mask](std::size_t magnitude) { return mask - magnitude + 1; };
    const auto min_int = zkevm_word_type(1) << 255;
    const zkevm_word_type large_divisor = (zkevm_word_type(1) << 126) - 1;
    const zkevm_word_type large_quotient = large_divisor - 2;
    const zkevm_word_type large_remainder = (zkevm_word_type(1) << 125) + 17;
    const zkevm_word_type large_dividend = large_divisor * large_quotient + large_remainder;

    // Dividend, divisor, quotient, remainder.
    const std::array<std::array<zkevm_word_type, 4>, 11> cases = {{
        {7, 3, 2, 1},
        {negative(7), 3, negative(2), negative(1)},
        {7, negative(3), negative(2), 1},
        {negative(7), negative(3), 2, negative(1)},
        {min_int, negative(1), min_int, 0},
        {negative(1), min_int, 0, negative(1)},
        {min_int, 1, min_int, 0},
        {min_int, min_int, 1, 0},
        {negative(7), 0, 0, 0},
        {0, negative(3), 0, 0},
        {large_dividend, large_divisor, large_quotient, large_remainder},
    }};

    zkevm_opcode_tester opcode_tester;
    for (const auto &[dividend, divisor, expected_quotient, expected_remainder] : cases) {
        const auto [quotient, remainder] = eth_signed_div(dividend, divisor);
        BOOST_CHECK_EQUAL(quotient, expected_quotient);
        BOOST_CHECK_EQUAL(remainder, expected_remainder);

        for (auto opcode : {zkevm_opcode::SDIV, zkevm_opcode::SMOD}) {
            opcode_tester.push_opcode(zkevm_opcode::PUSH32, divisor);
            opcode_tester.push_opcode(zkevm_opcode::PUSH32, dividend);
            opcode_tester.push_opcode(opcode);
        }
    }
    opcode_tester.push_opcode(zkevm_opcode::STOP);

    l1_size_restrictions max_sizes {};
    // Reserve the bytecode header and the zero row used by inactive lookups.
    max_sizes.max_bytecode = opcode_tester.get_bytecode().size() + 2;
    max_sizes.max_zkevm_rows = 320;
    max_sizes.max_state = 100;
    complex_opcode_test<big_field_type, small_field_type>(opcode_tester, max_sizes);
}
BOOST_AUTO_TEST_SUITE_END()
