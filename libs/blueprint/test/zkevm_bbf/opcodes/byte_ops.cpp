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

#define BOOST_TEST_MODULE blueprint_plonk_opcodes_test_byte_ops

#include <boost/assert.hpp>
#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/curves/alt_bn128.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/alt_bn128.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/babybear.hpp>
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

BOOST_AUTO_TEST_CASE(byte_ops) {
    zkevm_opcode_tester opcode_tester;

    l1_size_restrictions max_sizes;

    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0xFb70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::BYTE);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0xFb70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::SIGNEXTEND);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0xFb70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::SHL);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0xFb70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::SHR);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0xFb70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::SAR);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x8b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 0);
    opcode_tester.push_opcode(zkevm_opcode::BYTE);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x8b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 0);
    opcode_tester.push_opcode(zkevm_opcode::SIGNEXTEND);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x8b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 0);
    opcode_tester.push_opcode(zkevm_opcode::SHL);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x8b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 0);
    opcode_tester.push_opcode(zkevm_opcode::SHR);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x8b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 0);
    opcode_tester.push_opcode(zkevm_opcode::SAR);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x8b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 10);
    opcode_tester.push_opcode(zkevm_opcode::BYTE);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x8b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 10);
    opcode_tester.push_opcode(zkevm_opcode::SIGNEXTEND);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x8b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 10);
    opcode_tester.push_opcode(zkevm_opcode::SHL);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x8b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 10);
    opcode_tester.push_opcode(zkevm_opcode::SHR);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x8b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 10);
    opcode_tester.push_opcode(zkevm_opcode::SAR);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x8b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 257);
    opcode_tester.push_opcode(zkevm_opcode::BYTE);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x8b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 257);
    opcode_tester.push_opcode(zkevm_opcode::SIGNEXTEND);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x8b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 257);
    opcode_tester.push_opcode(zkevm_opcode::SHL);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x8b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 257);
    opcode_tester.push_opcode(zkevm_opcode::SHR);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x8b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 256);
    opcode_tester.push_opcode(zkevm_opcode::SHR);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x8b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 256);
    opcode_tester.push_opcode(zkevm_opcode::SHL);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x8b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 257);
    opcode_tester.push_opcode(zkevm_opcode::SAR);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x8b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 65538);
    opcode_tester.push_opcode(zkevm_opcode::BYTE);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x8b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 65538);
    opcode_tester.push_opcode(zkevm_opcode::SIGNEXTEND);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x8b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 65538);
    opcode_tester.push_opcode(zkevm_opcode::SHL);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x8b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 65538);
    opcode_tester.push_opcode(zkevm_opcode::SHR);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x8b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 65538);
    opcode_tester.push_opcode(zkevm_opcode::SAR);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 10);
    opcode_tester.push_opcode(zkevm_opcode::BYTE);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 10);
    opcode_tester.push_opcode(zkevm_opcode::SIGNEXTEND);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 10);
    opcode_tester.push_opcode(zkevm_opcode::SHL);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 10);
    opcode_tester.push_opcode(zkevm_opcode::SHR);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 10);
    opcode_tester.push_opcode(zkevm_opcode::SAR);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 30);
    opcode_tester.push_opcode(zkevm_opcode::BYTE);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 30);
    opcode_tester.push_opcode(zkevm_opcode::SIGNEXTEND);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 30);
    opcode_tester.push_opcode(zkevm_opcode::SHL);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 30);
    opcode_tester.push_opcode(zkevm_opcode::SHR);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 30);
    opcode_tester.push_opcode(zkevm_opcode::SAR);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 50);
    opcode_tester.push_opcode(zkevm_opcode::BYTE);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 50);
    opcode_tester.push_opcode(zkevm_opcode::SIGNEXTEND);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 50);
    opcode_tester.push_opcode(zkevm_opcode::SHL);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 50);
    opcode_tester.push_opcode(zkevm_opcode::SHR);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0x1b70726fb8d3a24da9ff9647225a18412b8f010425938504d73ebc8801e2e016_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 50);
    opcode_tester.push_opcode(zkevm_opcode::SAR);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 0x1234567890_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 1);
    opcode_tester.push_opcode(zkevm_opcode::BYTE);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 0x1234567890_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 1);
    opcode_tester.push_opcode(zkevm_opcode::SIGNEXTEND);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 0x1234567890_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 1);
    opcode_tester.push_opcode(zkevm_opcode::SHL);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 0x1234567890_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 1);
    opcode_tester.push_opcode(zkevm_opcode::SHR);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 0x1234567890_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 1);
    opcode_tester.push_opcode(zkevm_opcode::SAR);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 0x1234567890_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 31);
    opcode_tester.push_opcode(zkevm_opcode::BYTE);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 0x1234567890_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 32);
    opcode_tester.push_opcode(zkevm_opcode::BYTE);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 0x1234567890_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 31);
    opcode_tester.push_opcode(zkevm_opcode::SIGNEXTEND);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 0x1234567890_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 31);
    opcode_tester.push_opcode(zkevm_opcode::SHL);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 0x1234567890_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 31);
    opcode_tester.push_opcode(zkevm_opcode::SHR);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 0x1234567890_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 31);
    opcode_tester.push_opcode(zkevm_opcode::SAR);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 0x33_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 0x1_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::SAR);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF6_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 0x1_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::SAR);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 0x33_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 0x1_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::SHR);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 0x33_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32, 0x1_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::SHL);
    opcode_tester.push_opcode(zkevm_opcode::STOP);

    max_sizes.max_keccak_blocks = 30;
    max_sizes.max_bytecode = 6000;
    max_sizes.max_mpt = 0;
    max_sizes.max_rw = 3000;
    max_sizes.max_copy = 500;
    max_sizes.max_zkevm_rows = 700;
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
BOOST_AUTO_TEST_CASE(signextend_byte_boundaries) {
    const zkevm_word_type all_ones = ~zkevm_word_type(0);
    const zkevm_word_type high_bit = zkevm_word_type(1) << 255;
    struct example {
        zkevm_word_type index, value, expected;
    };
    const std::vector<example> cases = {{0, 0x7f, 0x7f},
                                        {0, 0x80, all_ones - 0x7f},
                                        {0, 0xff, all_ones},
                                        {0, high_bit | 0x7f, 0x7f},
                                        {1, 0x807f, all_ones - 0x7f80},
                                        {1, 0xff7fff, 0x7fff},
                                        {30, zkevm_word_type(0x80) << 240, zkevm_word_type(0xff80) << 240},
                                        {31, high_bit, high_bit},
                                        {32, 0x80, 0x80},
                                        {65535, 0xff80, 0xff80},
                                        {65536, 0x81, 0x81},
                                        {high_bit, 0x80, 0x80},
                                        {all_ones, 0x80, 0x80}};
    zkevm_opcode_tester program;
    for (const auto &ex : cases) {
        BOOST_CHECK_EQUAL(sign_extend_word(ex.index, ex.value), ex.expected);
        program.push_opcode(zkevm_opcode::PUSH32, ex.value);
        program.push_opcode(zkevm_opcode::PUSH32, ex.index);
        program.push_opcode(zkevm_opcode::SIGNEXTEND);
    }
    program.push_opcode(zkevm_opcode::STOP);

    opcode_tester_block_loader loader(program);
    zkevm_basic_input_generator trace((abstract_block_loader *)&loader);
    BOOST_REQUIRE(trace.get_execution_status());
    const auto states = trace.zkevm_states();
    const auto rw = trace.short_rw_operations();
    std::size_t case_index = 0, sign_boundary_write = rw.size();
    for (const auto &state : states) {
        if (state.opcode() != opcode_to_number(zkevm_opcode::SIGNEXTEND))
            continue;
        const auto write = std::find_if(rw.begin(), rw.end(), [&](const auto &r) {
            return r.op == rw_operation_type::stack && r.is_write && r.id == state.call_id() &&
                   r.address == state.stack_size() - 2 && r.rw_counter == state.rw_counter() + 2;
        });
        BOOST_REQUIRE(write != rw.end());
        BOOST_REQUIRE_LT(case_index, cases.size());
        BOOST_CHECK_EQUAL(write->value, cases[case_index].expected);
        if (case_index == 1)
            sign_boundary_write = write - rw.begin();
        ++case_index;
    }
    BOOST_REQUIRE_EQUAL(case_index, cases.size());
    BOOST_REQUIRE_LT(sign_boundary_write, rw.size());
    if (!assign || !check_satisfiability)
        return;

    auto verify = [&]<typename ProofField>(auto &builder, auto input) {
        input.rlc_challenge = 7;
        input.bytecodes = trace.bytecodes();
        input.rw_operations = rw;
        input.copy_events = trace.copy_events();
        input.zkevm_states = states;
        input.state_operations = trace.state_operations();
        if constexpr (requires { input.keccak_buffers; }) {
            input.keccak_buffers = trace.keccaks();
            input.exponentiations = trace.exponentiations();
        }
        auto [honest, component, desc] = builder.assign(input);
        BOOST_REQUIRE(builder.is_satisfied(honest, {.thread_pool_size = 2}));
        if (generate_proof) {
            BOOST_REQUIRE(check_proof<ProofField>(builder.get_circuit(), honest, desc));
        }
        input.rw_operations[sign_boundary_write].value = 0x80;
        auto [wrong_result, wrong_component, wrong_desc] = builder.assign(input);
        BOOST_CHECK(!builder.is_satisfied(wrong_result, {.thread_pool_size = 2}));
    };
    using size = std::size_t;
    const auto code_size = program.get_bytecode().size() + 2;
    if (should_run_circuit("zkevm-s")) {
        circuit_builder<small_field_type, zkevm_small_field::zkevm, size, size, size, size, size, size, size> builder(
            144, 8, 2, 2, 0, code_size, 64);
        verify.template operator()<nil::crypto3::algebra::fields::babybear_fp4>(
            builder, zkevm_small_field::zkevm<small_field_type, GenerationStage::assignment>::input_type {});
    }
    if (should_run_circuit("zkevm")) {
        circuit_builder<big_field_type, zkevm_big_field::zkevm, size, size, size, size, size, size> builder(
            144, 16, rw.size() + 2, 2, code_size, 64);
        verify.template operator()<big_field_type>(
            builder, zkevm_big_field::zkevm<big_field_type, GenerationStage::assignment>::input_type {});
    }
}
BOOST_AUTO_TEST_SUITE_END()