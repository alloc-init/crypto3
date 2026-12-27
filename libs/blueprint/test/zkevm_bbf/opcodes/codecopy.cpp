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

#define BOOST_TEST_MODULE blueprint_plonk_opcodes_test_codecopy

#include <boost/assert.hpp>
#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/curves/alt_bn128.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/alt_bn128.hpp>
#include <nil/crypto3/algebra/fields/babybear/base_field.hpp>
#include <nil/crypto3/algebra/random_element.hpp>

#include <nil/crypto3/hash/algorithm/hash.hpp>
#include <nil/crypto3/hash/keccak.hpp>
#include <nil/crypto3/hash/sha2.hpp>

#include "./opcode_test_fixture.hpp"

using namespace nil::crypto3;
using namespace nil::blueprint::bbf;

// Remember that in production sizes should be preset.
// Here they are different for different tests just for fast and easy testing
BOOST_GLOBAL_FIXTURE(zkEVMGlobalFixture);
BOOST_FIXTURE_TEST_SUITE(zkevm_opcode_test_suite, zkEVMOpcodeTestFixture)
using big_field_type = typename nil::crypto3::algebra::curves::alt_bn128_254::scalar_field_type;
using small_field_type = typename algebra::fields::babybear;

BOOST_AUTO_TEST_CASE(copy_reads_bytecode_rows) {
    if (!check_satisfiability || !should_run_circuit("copy-s")) {
        return;
    }

    using field = small_field_type::small_subfield;
    using arg = std::size_t;
    circuit_builder<field, zkevm_small_field::copy, arg, arg, arg, arg, arg, arg, arg> builder(4, 8, 1, 8, 1, 4, 8);
    const std::vector<std::uint8_t> code = {0x60, 0xab, 0x00};
    auto check_copy = [&](std::uint8_t first_byte) {
        zkevm_small_field::copy<field, GenerationStage::assignment>::input_type input {};
        input.rlc_challenge = 7;
        input.bytecodes.new_buffer(code);
        auto event = codecopy_copy_event(input.bytecodes.get_data().front().second, 0, 1, 0, 1, 2);
        event.push_byte(first_byte);
        event.push_byte(code[1]);
        input.copy_events.push_back(event);
        input.rw_operations.push_back(memory_rw_operation(1, 0, 1, true, first_byte));
        input.rw_operations.push_back(memory_rw_operation(1, 1, 2, true, code[1]));
        auto [assignment, component, description] = builder.assign(input);
        return builder.is_satisfied(assignment);
    };

    BOOST_REQUIRE(check_copy(code.front()));
    BOOST_CHECK(!check_copy(static_cast<std::uint8_t>(code.size())));

    zkevm_small_field::copy<field, GenerationStage::assignment>::input_type oversized {};
    oversized.bytecodes.new_buffer(std::vector<std::uint8_t>(8, 0));
    BOOST_CHECK_THROW(builder.assign(oversized), std::invalid_argument);
    oversized.bytecodes = {};
    for (std::size_t i = 0; i < 5; ++i) {
        oversized.keccak_buffers.new_buffer(code);
    }
    BOOST_CHECK_THROW(builder.assign(oversized), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(codecopy) {
    zkevm_opcode_tester opcode_tester;

    l1_size_restrictions max_sizes;

    opcode_tester.push_opcode(zkevm_opcode::PUSH1, 0x10_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH1, 0x0_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH1, 0x0_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::CODECOPY);
    opcode_tester.push_opcode(zkevm_opcode::PUSH1, 0x8_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH1, 0x1F_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH1, 0x0_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::CODECOPY);
    opcode_tester.push_opcode(zkevm_opcode::PUSH1, 0x90_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH1, 0x0_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH1, 0x0_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::CODECOPY);
    // huge offset
    opcode_tester.push_opcode(zkevm_opcode::PUSH1, 0x5_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH5, 0x0);
    opcode_tester.push_opcode(zkevm_opcode::CODECOPY);
    opcode_tester.push_opcode(zkevm_opcode::STOP);
    // test with metadata
    std::vector<std::uint8_t> metadata = {0xa1, 0x65, 0x62, 0x7a, 0x7a, 0x72, 0x30, 0x58, 0x20, 0x12, 0x34,
                                          0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44, 0x55,
                                          0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00,
                                          0x64, 0x73, 0x6f, 0x6c, 0x63, 0x43, 0x00, 0x08, 0x11, 0x00, 0x33};
    opcode_tester.push_metadata(metadata);

    max_sizes.max_keccak_blocks = 10;
    max_sizes.max_bytecode = 200;
    max_sizes.max_mpt = 0;
    max_sizes.max_rw = 200;
    max_sizes.max_copy_events = 50;
    max_sizes.max_copy = 300;
    max_sizes.max_zkevm_rows = 250;
    max_sizes.max_exp_rows = 500;
    max_sizes.max_exponentiations = 50;
    max_sizes.max_state = 50;

    if (circuits_to_run.empty()) {
        // circuits_to_run.insert("zkevm");
        // circuits_to_run.insert("zkevm-wide");
        // circuits_to_run.insert("rw");
        // circuits_to_run.insert("bytecode");
        // circuits_to_run.insert("copy");

        circuits_to_run.insert("bytecode-s");
        circuits_to_run.insert("zkevm-s");
        circuits_to_run.insert("rw-s");
        circuits_to_run.insert("copy-s");
        circuits_to_run.insert("zkevm-s");
    }
    complex_opcode_test<big_field_type, small_field_type>(opcode_tester, max_sizes);
}

BOOST_AUTO_TEST_CASE(codecopy_exact_gas_boundary) {
    if (!should_run_circuit("zkevm-s"))
        return;
    using field = small_field_type::small_subfield;
    using size = std::size_t;
    using evm = zkevm_small_field::zkevm<field, GenerationStage::assignment>;
    zkevm_opcode_tester program;
    program.push_opcode(zkevm_opcode::PUSH1, 1u);
    program.push_opcode(zkevm_opcode::PUSH0);
    program.push_opcode(zkevm_opcode::PUSH0);
    program.push_opcode(zkevm_opcode::CODECOPY);
    program.push_opcode(zkevm_opcode::STOP);

    // From empty memory, copying one byte costs 3 base + 3 copy + 3 expansion.
    constexpr size fee = 9;
    circuit_builder<field, zkevm_small_field::zkevm, size, size, size, size, size, size, size, size, size> builder(
        40, 4, 3, 2, 0, 16, 24, 0, 40);
    for (const size gas : {fee - 1, fee}) {
        opcode_tester_block_loader loader(program, 21000 + 7 + gas);
        zkevm_basic_input_generator trace((abstract_block_loader *)&loader);
        BOOST_REQUIRE(trace.get_execution_status());
        evm::input_type input {};
        input.rlc_challenge = 7;
        input.bytecodes = trace.bytecodes();
        input.rw_operations = trace.short_rw_operations();
        input.copy_events = trace.copy_events();
        input.zkevm_states = trace.zkevm_states();
        input.state_operations = trace.state_operations();
        input.timeline = trace.timeline();

        const auto expected = gas < fee ? zkevm_opcode::error_codecopy : zkevm_opcode::CODECOPY;
        const auto step = std::find_if(input.zkevm_states.begin(), input.zkevm_states.end(),
                                       [&](const auto &state) { return state.opcode() == opcode_to_number(expected); });
        BOOST_REQUIRE(step != input.zkevm_states.end());
        BOOST_REQUIRE(std::next(step) != input.zkevm_states.end());
        BOOST_CHECK_EQUAL(step->gas(), gas);
        BOOST_CHECK_EQUAL(std::next(step)->gas(), 0u);
        BOOST_CHECK_EQUAL(std::next(step)->rw_counter() - step->rw_counter(), gas < fee ? 3u : 4u);
        BOOST_CHECK_EQUAL(std::next(step)->opcode(),
                          opcode_to_number(gas < fee ? zkevm_opcode::end_transaction : zkevm_opcode::STOP));
        if (!assign)
            continue;
        auto [assignment, component, description] = builder.assign(input);
        if (!check_satisfiability)
            continue;
        BOOST_REQUIRE(builder.is_satisfied(assignment, {.thread_pool_size = 2}));

        if (gas < fee) {
            // Keep the fault and original gas, but present a zero-length copy in both
            // the opcode witness and its stack read. Its true cost is only 3.
            zkevm_state zero_copy(step->call_id(), step->bytecode_hash(), step->pc(), step->opcode(),
                                  step->stack_size(), step->memory_size(), step->gas(), step->rw_counter());
            zero_copy.load_stack({0, 0, 0}, 3);
            zero_copy.load_size_t_field(zkevm_state_size_t_field::depth, step->depth());
            *step = std::move(zero_copy);
            const auto length_read =
                std::find_if(input.rw_operations.begin(), input.rw_operations.end(), [&](const auto &rw) {
                    return rw.op == rw_operation_type::stack && !rw.is_write && rw.id == step->call_id() &&
                           rw.rw_counter == step->rw_counter() + 2;
                });
            BOOST_REQUIRE(length_read != input.rw_operations.end());
            length_read->value = 0;
            auto [invalid, forged, invalid_description] = builder.assign(input);
            BOOST_CHECK(!builder.is_satisfied(invalid, {.thread_pool_size = 2}));
        }
    }
}

BOOST_AUTO_TEST_CASE(codecopy_length_overflow) {
    zkevm_opcode_tester opcode_tester;

    l1_size_restrictions max_sizes;

    // huge length
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH1, 0x0_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH5, hex_string_to_bytes("0x200000"));
    opcode_tester.push_opcode(zkevm_opcode::CODECOPY);

    max_sizes.max_keccak_blocks = 10;
    max_sizes.max_bytecode = 200;
    max_sizes.max_mpt = 0;
    max_sizes.max_rw = 200;
    max_sizes.max_small_field_read_write_rows = max_sizes.max_rw;
    max_sizes.max_copy_events = 5;
    max_sizes.max_copy = 200;
    max_sizes.max_zkevm_rows = 200;
    max_sizes.max_exp_rows = 200;
    max_sizes.max_state = 50;
    max_sizes.max_exponentiations = 5;

    if (circuits_to_run.empty()) {
        // circuits_to_run.insert("zkevm");
        // circuits_to_run.insert("zkevm-wide");
        // circuits_to_run.insert("rw");
        // circuits_to_run.insert("bytecode");
        // circuits_to_run.insert("copy");

        circuits_to_run.insert("bytecode-s");
        circuits_to_run.insert("zkevm-s");
        circuits_to_run.insert("rw-s");
        circuits_to_run.insert("copy-s");
        circuits_to_run.insert("zkevm-s");
    }
    complex_opcode_test<big_field_type, small_field_type>(opcode_tester, max_sizes);
}

BOOST_AUTO_TEST_CASE(codecopy_destination_overflow) {
    zkevm_opcode_tester opcode_tester;

    l1_size_restrictions max_sizes;

    // huge length
    opcode_tester.push_opcode(zkevm_opcode::PUSH5, hex_string_to_bytes("0x200000"));
    opcode_tester.push_opcode(zkevm_opcode::PUSH1, 0x0_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::PUSH32,
                              0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF_cppui_modular256);
    opcode_tester.push_opcode(zkevm_opcode::CODECOPY);

    max_sizes.max_keccak_blocks = 10;
    max_sizes.max_bytecode = 200;
    max_sizes.max_mpt = 0;
    max_sizes.max_rw = 200;
    max_sizes.max_small_field_read_write_rows = max_sizes.max_rw;
    max_sizes.max_copy_events = 5;
    max_sizes.max_copy = 200;
    max_sizes.max_zkevm_rows = 200;
    max_sizes.max_exp_rows = 200;
    max_sizes.max_state = 50;
    max_sizes.max_exponentiations = 5;

    if (circuits_to_run.empty()) {
        // circuits_to_run.insert("zkevm");
        // circuits_to_run.insert("zkevm-wide");
        // circuits_to_run.insert("rw");
        // circuits_to_run.insert("bytecode");
        // circuits_to_run.insert("copy");

        circuits_to_run.insert("bytecode-s");
        circuits_to_run.insert("zkevm-s");
        circuits_to_run.insert("rw-s");
        circuits_to_run.insert("copy-s");
    }
    complex_opcode_test<big_field_type, small_field_type>(opcode_tester, max_sizes);
}
BOOST_AUTO_TEST_SUITE_END()
