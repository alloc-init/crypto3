#define BOOST_TEST_MODULE blueprint_zkevm_shared_arithmetic

#include <boost/test/unit_test.hpp>
#include <nil/crypto3/algebra/curves/alt_bn128.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/alt_bn128.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/babybear.hpp>
#include <nil/blueprint/zkevm_bbf/input_generators/basic_input_generator.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/opcode_tester.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/circuits/zkevm.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/circuits/zkevm.hpp>
#include "../circuit_test_fixture.hpp"

using namespace nil::blueprint;
using namespace nil::blueprint::bbf;
BOOST_GLOBAL_FIXTURE(zkEVMGlobalFixture);

BOOST_FIXTURE_TEST_CASE(arithmetic_trace_matches_both_backends, CircuitTestFixture) {
    using enum zkevm_opcode;
    const zkevm_word_type mask = ~zkevm_word_type(0), top_bit = zkevm_word_type(1) << 255;
    struct example {
        zkevm_opcode op;
        std::vector<zkevm_word_type> stack;
        zkevm_word_type result;
    };
    const std::vector<example> cases = {{ADD, {mask, 1}, 0},
                                        {SUB, {0, 1}, mask},
                                        {MUL, {65536, 65536}, zkevm_word_type(1) << 32},
                                        {DIV, {31, 6}, 5},
                                        {MOD, {31, 6}, 1},
                                        {SDIV, {mask - 6, 3}, mask - 1},
                                        {SMOD, {mask - 6, 3}, mask},
                                        {ADDMOD, {mask, 2, 17}, 2},
                                        {MULMOD, {mask, mask, 17}, 0},
                                        {EXP, {3, 3}, 27},
                                        {SIGNEXTEND, {0, 0x80}, mask - 0x7f},
                                        {LT, {1, 2}, 1},
                                        {GT, {1, 2}, 0},
                                        {SLT, {mask, 2}, 1},
                                        {SGT, {mask, 2}, 0},
                                        {EQ, {top_bit, top_bit}, 1},
                                        {ISZERO, {top_bit}, 0},
                                        {ISZERO, {0}, 1},
                                        {NOT, {top_bit}, top_bit - 1},
                                        {AND, {0x55, 0x33}, 0x11},
                                        {OR, {0x55, 0x33}, 0x77},
                                        {XOR, {0x55, 0x33}, 0x66},
                                        {BYTE, {0, top_bit}, 0x80},
                                        {BYTE, {32, mask}, 0},
                                        {SHL, {0, mask}, mask},
                                        {SHR, {0, mask}, mask},
                                        {SHL, {15, 0x1234}, 0x91a0000},
                                        {SHR, {15, 0x91a0000}, 0x1234},
                                        {SHL, {16, mask}, mask - 0xffff},
                                        {SHR, {16, top_bit}, zkevm_word_type(1) << 239},
                                        {SHL, {255, 3}, top_bit},
                                        {SHR, {255, top_bit}, 1},
                                        {SHL, {256, mask}, 0},
                                        {SHR, {top_bit, mask}, 0},
                                        {SAR, {255, top_bit}, mask},
                                        {DIV, {mask, 0}, 0},
                                        {MOD, {mask, 0}, 0},
                                        {SDIV, {mask, 0}, 0},
                                        {SMOD, {mask, 0}, 0},
                                        {SDIV, {top_bit, mask}, top_bit},
                                        {SMOD, {top_bit, mask}, 0},
                                        {ADDMOD, {mask, mask, 0}, 0},
                                        {MULMOD, {mask, mask, 0}, 0},
                                        {MULMOD, {mask, mask, mask - 2}, 4},
                                        {SAR, {top_bit, top_bit}, mask}};
    zkevm_opcode_tester program;
    for (const auto &ex : cases) {
        for (auto it = ex.stack.rbegin(); it != ex.stack.rend(); ++it) {
            const auto width = std::max<std::size_t>(1, count_significant_bytes(*it));
            program.push_opcode(opcode_from_number(0x5f + width), *it);
        }
        program.push_opcode(ex.op);
    }
    program.push_opcode(STOP);
    opcode_tester_block_loader loader(program);
    zkevm_basic_input_generator trace((abstract_block_loader *)&loader);
    BOOST_REQUIRE(trace.get_execution_status());
    const auto states = trace.zkevm_states();
    const auto rw = trace.short_rw_operations();
    std::size_t next = 0;
    std::vector<std::size_t> negative_results;
    for (const auto &state : states) {
        if (next == cases.size() || state.opcode() != opcode_to_number(cases[next].op))
            continue;
        const auto &ex = cases[next++];
        const auto write = std::find_if(rw.begin(), rw.end(), [&](const auto &op) {
            return op.op == rw_operation_type::stack && op.is_write && op.id == state.call_id() &&
                   op.rw_counter == state.rw_counter() + ex.stack.size() &&
                   op.address == state.stack_size() - ex.stack.size();
        });
        BOOST_REQUIRE(write != rw.end());
        BOOST_TEST_CONTEXT(opcode_to_string(ex.op)) {
            BOOST_CHECK_EQUAL(write->value, ex.result);
        }
        if ((ex.op == ISZERO && ex.stack[0] != 0) || ((ex.op == SHR || ex.op == SHL) && ex.stack[0] == 15))
            negative_results.push_back(write - rw.begin());
    }
    BOOST_REQUIRE_EQUAL(next, cases.size());
    BOOST_REQUIRE_EQUAL(negative_results.size(), 3);

    const auto code_size = program.get_bytecode().size() + 2;
    auto verify = [&]<class ProofField>(auto &builder, auto input) {
        input.rlc_challenge = 7;
        input.bytecodes = trace.bytecodes();
        input.rw_operations = rw;
        input.copy_events = trace.copy_events();
        input.zkevm_states = states;
        input.state_operations = trace.state_operations();
        if constexpr (requires { input.exponentiations; }) {
            input.exponentiations = trace.exponentiations();
            input.keccak_buffers = trace.keccaks();
        } else {
            input.timeline = trace.timeline();
        }
        auto [honest, component, desc] = builder.assign(input);
        BOOST_REQUIRE(builder.is_satisfied(honest, {.thread_pool_size = 2}));
        if (generate_proof)
            BOOST_REQUIRE(check_proof<ProofField>(builder.get_circuit(), honest, desc));
        for (const auto index : negative_results) {
            input.rw_operations[index].value ^= 1;
            auto [invalid, bad_component, bad_desc] = builder.assign(input);
            BOOST_CHECK(!builder.is_satisfied(invalid, {.thread_pool_size = 2}));
            input.rw_operations[index].value ^= 1;
        }
    };
    using size = std::size_t;
    using small = nil::crypto3::algebra::fields::babybear;
    using big = nil::crypto3::algebra::curves::alt_bn128_254::scalar_field_type;
    if (should_run_circuit("zkevm-s")) {
        circuit_builder<small, zkevm_small_field::zkevm, size, size, size, size, size, size, size, size> builder(
            576, 8, 2, 2, 4, code_size, 64, 3);
        verify.template operator()<nil::crypto3::algebra::fields::babybear_fp4>(
            builder, zkevm_small_field::zkevm<small, GenerationStage::assignment>::input_type {});
    }
    if (should_run_circuit("zkevm")) {
        circuit_builder<big, zkevm_big_field::zkevm, size, size, size, size, size, size> builder(576, 16, rw.size() + 2,
                                                                                                 4, code_size, 64);
        verify.template operator()<big>(builder,
                                        zkevm_big_field::zkevm<big, GenerationStage::assignment>::input_type {});
    }
}
