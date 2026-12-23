#define BOOST_TEST_MODULE blueprint_zkevm_mcopy

#include <boost/test/unit_test.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/babybear.hpp>
#include <nil/crypto3/algebra/fields/babybear/base_field.hpp>
#include <nil/blueprint/bbf/circuit_builder.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/circuits/zkevm.hpp>
#include "hardhat_mcopy_fixture.hpp"

namespace {
    using namespace nil::blueprint;
    using namespace nil::blueprint::bbf;
    namespace small = nil::blueprint::bbf::zkevm_small_field;
    using field = nil::crypto3::algebra::fields::babybear;
    using input_type = small::zkevm<field, GenerationStage::assignment>::input_type;
    using sz = std::size_t;
    using executor = circuit_builder<field, small::zkevm, sz, sz, sz, sz, sz, sz, sz, sz, sz, small::call_frame_limits>;

    input_type input_for(const mcopy_fixture::ptree &example) {
        const zkevm_hardhat_input_generator trace(mcopy_fixture::capture(example));
        input_type input {};
        input.rlc_challenge = 7;
        input.bytecodes = trace.bytecodes();
        input.zkevm_states = trace.zkevm_states();
        input.copy_events = trace.copy_events();
        input.rw_operations = trace.short_rw_operations();
        input.timeline = trace.timeline();
        input.state_operations = trace.state_operations();
        input.call_state_data = trace.call_state_data();
        return input;
    }

    bool accepts(executor &builder, const input_type &input) {
        auto [assignment, component, description] = builder.assign(input);
        return builder.is_satisfied(assignment, {.thread_pool_size = 2});
    }
}    // namespace

BOOST_AUTO_TEST_CASE(babybear_executes_oracle_copies_and_constrains_each_rw_byte) {
    const auto examples = mcopy_fixture::oracle_cases();
    small::call_frame_limits limits {.copy_rows = 36};
    executor builder(64, 4, 2, 1, 0, 100, 64, 0, 128, limits);
    for (const auto &[id, example] : examples) {
        const auto name = example.get<std::string>("name");
        if (name == "push-immediate" || name == "unreached-mcopy")
            continue;
        BOOST_TEST_CONTEXT(name) {
            auto input = input_for(example);
            BOOST_REQUIRE(accepts(builder, input));
            if (name == "dynamic-out-of-gas") {
                const auto it =
                    std::find_if(input.zkevm_states.begin(), input.zkevm_states.end(), [](const auto &step) {
                        return step.opcode() == opcode_to_number(zkevm_opcode::error_mcopy);
                    });
                BOOST_REQUIRE(it != input.zkevm_states.end());
                zkevm_state false_fault(it->call_id(), it->bytecode_hash(), it->pc(), it->opcode(), it->stack_size(),
                                        it->memory_size(), 6, it->rw_counter());
                false_fault.load_stack({it->stack_top(2), it->stack_top(1), it->stack_top()}, 3);
                false_fault.load_size_t_field(zkevm_state_size_t_field::depth, it->depth());
                false_fault.load_size_t_field(zkevm_state_size_t_field::modified_items_amount,
                                              it->modified_items_amount());
                *it = false_fault;
                BOOST_CHECK(!accepts(builder, input));
            }
            if (name != "right-overlap")
                continue;
            const auto honest = input.copy_events.at(0);
            ++input.copy_events[0].dst_counter_2;
            BOOST_CHECK(!accepts(builder, input));
            input.copy_events[0] = honest;
            const auto write =
                std::find_if(input.rw_operations.begin(), input.rw_operations.end(), [&](const auto &rw) {
                    return rw.op == rw_operation_type::memory && rw.is_write && rw.rw_counter == honest.dst_counter_2;
                });
            BOOST_REQUIRE(write != input.rw_operations.end());
            write->value ^= 1;
            BOOST_CHECK(!accepts(builder, input));
            write->value ^= 1;
            input.copy_events.clear();
            BOOST_CHECK(!accepts(builder, input));
        }
    }
}

BOOST_AUTO_TEST_CASE(mcopy_requires_copy_capacity_and_the_selected_fork) {
    small::call_frame_limits limits;
    BOOST_CHECK(!limits.memory_copy_enabled());
    limits.copy_rows = 5;
    BOOST_CHECK(limits.memory_copy_enabled());
    limits.static_calls = evm_execution_protocol::ethereum_paris;
    BOOST_CHECK(!limits.memory_copy_enabled());
    limits.static_calls = evm_execution_protocol::nil_evmpp;
    BOOST_CHECK(limits.memory_copy_enabled());
    limits.log_rules = receipt_log_rules::ethereum_paris;
    BOOST_CHECK(!limits.memory_copy_enabled());

    const auto reached = input_for(mcopy_fixture::oracle_cases().front().second);
    limits.static_calls.reset();
    for (auto unsupported : {small::call_frame_limits {}, limits}) {
        executor verifier(64, 4, 2, 1, 0, 100, 64, 0, 128, unsupported);
        BOOST_CHECK_EXCEPTION(verifier.assign(reached), std::invalid_argument, [](const auto &error) {
            return std::string_view(error.what()).find("Unsupported small-field zkEVM opcode 0x5e") !=
                   std::string_view::npos;
        });
    }
}
