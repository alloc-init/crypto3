#define BOOST_TEST_MODULE blueprint_zkevm_small_field_keccak

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <limits>
#include <vector>

#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/fields/arithmetic_params/babybear.hpp>
#include <nil/crypto3/algebra/fields/babybear/base_field.hpp>
#include <nil/blueprint/bbf/circuit_builder.hpp>
#include <nil/blueprint/zkevm_bbf/input_generators/basic_input_generator.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/opcode_tester.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/circuits/zkevm.hpp>

namespace {
    using namespace nil::blueprint;
    using namespace nil::blueprint::bbf;
    using field_type = nil::crypto3::algebra::fields::babybear;
    using evm = zkevm_small_field::zkevm_with_authenticated_bytecode<field_type, GenerationStage::assignment>;

    void check_keccak_execution(const zkevm_opcode_tester &program, const std::vector<std::uint8_t> &message,
                                const zkevm_word_type &offset, std::size_t gas_cost, std::size_t keccak_blocks) {
        opcode_tester_block_loader loader(program);
        zkevm_basic_input_generator trace((abstract_block_loader *)&loader);
        BOOST_REQUIRE(trace.get_execution_status());

        evm::input_type input {};
        input.rlc_challenge = 7;
        input.bytecodes = trace.bytecodes();
        input.rw_operations = trace.short_rw_operations();
        input.state_operations = trace.state_operations();
        input.copy_events = trace.copy_events();
        input.zkevm_states = trace.zkevm_states();
        input.timeline = trace.timeline();

        const auto step = std::find_if(input.zkevm_states.begin(), input.zkevm_states.end(), [](const auto &row) {
            return row.opcode() == opcode_to_number(zkevm_opcode::KECCAK256);
        });
        BOOST_REQUIRE(step != input.zkevm_states.end());
        BOOST_CHECK_EQUAL(step->stack_top(), offset);
        BOOST_CHECK_EQUAL(step->stack_top(1), message.size());

        const auto stop = std::next(step);
        BOOST_REQUIRE(stop != input.zkevm_states.end());
        BOOST_REQUIRE_EQUAL(stop->opcode(), opcode_to_number(zkevm_opcode::STOP));
        BOOST_CHECK_EQUAL(step->gas() - stop->gas(), gas_cost);
        const auto expected_memory = message.empty() ? step->memory_size() : std::size_t(offset) + message.size();
        BOOST_CHECK_EQUAL((stop->memory_size() + 31) / 32, (expected_memory + 31) / 32);
        BOOST_CHECK_EQUAL(stop->rw_counter() - step->rw_counter(), message.size() + 3);

        const auto stack_result =
            std::find_if(input.rw_operations.begin(), input.rw_operations.end(), [&](const auto &row) {
                return row.op == rw_operation_type::stack && row.id == step->call_id() && row.is_write &&
                       row.rw_counter + 1 == stop->rw_counter();
            });
        BOOST_REQUIRE(stack_result != input.rw_operations.end());
        BOOST_CHECK_EQUAL(stack_result->value, nil::blueprint::bbf::zkevm_keccak_hash(message));

        using arg = std::size_t;
        circuit_builder<field_type, zkevm_small_field::zkevm_with_authenticated_bytecode, arg, arg, arg, arg, arg, arg,
                        arg, arg, arg, arg, arg, zkevm_small_field::call_frame_limits, arg>
            builder(64, 8, 2, 2, 0, 64, 32, 1, 2, 0, 128, {}, keccak_blocks);
        auto [assignment, component, description] = builder.assign(input);
        BOOST_CHECK(builder.is_satisfied(assignment, {.thread_pool_size = 2}));
    }
}    // namespace

BOOST_AUTO_TEST_CASE(empty_keccak_ignores_the_full_width_memory_offset) {
    const zkevm_word_type offset = std::numeric_limits<zkevm_word_type>::max();
    zkevm_opcode_tester program;
    program.push_opcode(zkevm_opcode::PUSH1, 0u);
    program.push_opcode(zkevm_opcode::PUSH32, offset);
    program.push_opcode(zkevm_opcode::KECCAK256);
    program.push_opcode(zkevm_opcode::STOP);

    check_keccak_execution(program, {}, offset, 30, 1);
}

BOOST_AUTO_TEST_CASE(keccak_hashes_memory_across_the_rate_boundary) {
    const std::vector<std::uint8_t> stored {0xa1, 0xb2, 0xc3, 0xd4};
    constexpr std::size_t offset = 28;
    constexpr std::size_t length = 137;
    zkevm_opcode_tester program;
    program.push_opcode(zkevm_opcode::PUSH4, stored);
    program.push_opcode(zkevm_opcode::PUSH1, 0u);
    program.push_opcode(zkevm_opcode::MSTORE);
    program.push_opcode(zkevm_opcode::PUSH1, length);
    program.push_opcode(zkevm_opcode::PUSH1, offset);
    program.push_opcode(zkevm_opcode::KECCAK256);
    program.push_opcode(zkevm_opcode::STOP);

    std::vector<std::uint8_t> message = stored;
    message.resize(length, 0);
    // Five gas words are hashed, and memory grows from one to six words.
    check_keccak_execution(program, message, offset, 30 + 6 * 5 + 3 * 5, 2);
}
