#define BOOST_TEST_MODULE blueprint_zkevm_static_calls

#include <boost/property_tree/json_parser.hpp>
#include <boost/test/unit_test.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/babybear.hpp>
#include <nil/crypto3/algebra/fields/babybear/base_field.hpp>
#include <nil/blueprint/bbf/circuit_builder.hpp>
#include <nil/blueprint/zkevm_bbf/input_generators/basic_input_generator.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/opcode_tester.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/circuits/zkevm.hpp>
#include "../circuit_test_fixture.hpp"
#include "fixture_bytecode.hpp"
#include "call_fixture.hpp"

namespace {
    using namespace nil::blueprint;
    using namespace nil::blueprint::bbf;
    using namespace nil::blueprint::bbf::zkevm_small_field;
    using field = nil::crypto3::algebra::fields::babybear;
    using evm = zkevm_with_authenticated_bytecode<field, GenerationStage::assignment>;
}    // namespace

BOOST_GLOBAL_FIXTURE(zkEVMGlobalFixture);
BOOST_FIXTURE_TEST_CASE(static_child_matches_paris_execution, CircuitTestFixture) {
    boost::property_tree::ptree fixture;
    boost::property_tree::read_json(std::string(TEST_DATA_DIR) + "static_call/paris.json", fixture);
    const auto address = hex_string_to_bytes("0x" + fixture.get<std::string>("address"));
    const auto budget = fixture.get<std::size_t>("gas_limit");
    for (const auto &entry : fixture.get_child("cases")) {
        const auto &v = entry.second;
        const auto name = v.get<std::string>("name");
        const auto bytes = hex_string_to_bytes("0x" + v.get<std::string>("bytecode"));
        auto code = opcode_fixtures::program(bytes);
        for (auto protocol : {evm_execution_protocol::ethereum_paris, evm_execution_protocol::nil_evmpp}) {
            opcode_tester_block_loader loader(code, budget);
            zkevm_basic_input_generator trace((abstract_block_loader *)&loader, calldata_copy_offsets::bounded,
                                              exceptional_rollback::empty_only, std::nullopt, protocol);
            if (name.starts_with("forbidden-") || name == "nested-call" || name == "other-address") {
                BOOST_CHECK(!trace.get_execution_status());
                continue;
            }
            BOOST_REQUIRE_MESSAGE(trace.get_execution_status(), name);
            const auto result = opcode_fixtures::call_result(v, address, bytes, budget);
            const auto states = trace.zkevm_states();
            const auto open = std::ranges::find_if(states, [](const auto &s) { return s.opcode() == 0xfa; });
            const auto close = std::ranges::find_if(
                states, [](const auto &s) { return s.opcode() == opcode_to_number(zkevm_opcode::end_call); });
            BOOST_REQUIRE(open != states.end() && close != states.end());
            BOOST_CHECK_EQUAL(open->gas(), result.gas_before);
            BOOST_CHECK_EQUAL(std::next(open, 2)->gas(), result.forwarded);
            BOOST_CHECK_EQUAL(std::next(close)->gas(), result.resumed_gas);
            BOOST_CHECK_EQUAL(close->call_status, result.success != 0);
            BOOST_CHECK_EQUAL(close->full_return_size, result.return_size);
            // Both selected protocols execute the same Paris-valid fixture. One proof covers the Paris VK.
            if (protocol == evm_execution_protocol::nil_evmpp && name != "self-return")
                continue;
            evm::input_type input {};
            input.rlc_challenge = 7;
            input.bytecodes = trace.bytecodes();
            input.rw_operations = trace.short_rw_operations();
            input.copy_events = trace.copy_events();
            input.state_operations = trace.state_operations();
            input.zkevm_states = states;
            input.timeline = trace.timeline();
            input.call_state_data = trace.call_state_data();
            input.identity_calls = trace.identity_calls();
            input.static_result = result.fields<field::value_type>();
            using s = std::size_t;
            call_frame_limits limits {.frames = 1,
                                      .copy_rows = 16,
                                      .identity_calls = 1,
                                      .identity_input_size = 1,
                                      .static_calls = protocol,
                                      .static_input_bytes = result.arguments.size(),
                                      .static_return_bytes = result.copied.size()};
            circuit_builder<field, zkevm_with_authenticated_bytecode, s, s, s, s, s, s, s, s, s, s, s,
                            call_frame_limits>
                builder(128, 6, 1, 1, 0, bytes.size() + 4, 96, 1, 2, 0, 256, limits);
            auto [assignment, component, desc] = builder.assign(input);
            BOOST_REQUIRE_MESSAGE(builder.is_satisfied(assignment, {.thread_pool_size = 2}), name);
            if (protocol != evm_execution_protocol::ethereum_paris || name != "self-return")
                continue;
            if (generate_proof) {
                using extension = nil::crypto3::algebra::fields::babybear_fp4;
                auto values = result.fields<extension::value_type>();
                values.insert(values.begin(), 7);
                proof_public_input<extension> statement {values}, wrong {values};
                wrong[0].back() += 1;
                BOOST_REQUIRE(check_proof<extension>(builder.get_circuit(), assignment, desc,
                                                     {{statement, true}, {wrong, false}}));
            }
            const auto context_value = std::ranges::find_if(input.rw_operations, [&](const auto &row) {
                return row.op == rw_operation_type::call_context && row.id == close->call_id() &&
                       row.address == std::size_t(call_context_field::call_context_value);
            });
            BOOST_REQUIRE(context_value != input.rw_operations.end());
            context_value->value = 1;
            {
                auto [bad, forged, shape] = builder.assign(input);
                BOOST_CHECK(!builder.is_satisfied(bad, {.thread_pool_size = 2}));
            }
            context_value->value = 0;
            for (auto index : {std::size_t(0), std::size_t(11), std::size_t(29), std::size_t(30), std::size_t(31),
                               static_call_result::entry_gas_index, static_call_result::fixed_fields,
                               static_call_result::fixed_fields + 1}) {
                input.static_result->at(index) += 1;
                auto [bad, forged, shape] = builder.assign(input);
                BOOST_CHECK(!builder.is_satisfied(bad, {.thread_pool_size = 2}));
                input.static_result->at(index) -= 1;
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(static_call_checks_protocol_and_public_integer_encoding) {
    zkevm_opcode_tester code;
    for (std::size_t i = 0; i < 4; ++i)
        code.push_opcode(zkevm_opcode::PUSH0);
    code.push_opcode(zkevm_opcode::PUSH1, 4u);
    code.push_opcode(zkevm_opcode::PUSH1, 15u);
    code.push_opcode(zkevm_opcode::STATICCALL);
    code.push_opcode(zkevm_opcode::STOP);
    for (auto protocol : {evm_execution_protocol::ethereum_paris, evm_execution_protocol::nil_evmpp}) {
        opcode_tester_block_loader loader(code, 50000);
        zkevm_basic_input_generator trace((abstract_block_loader *)&loader, calldata_copy_offsets::bounded,
                                          exceptional_rollback::empty_only, std::nullopt, protocol);
        BOOST_CHECK_EQUAL(trace.get_execution_status(), protocol == evm_execution_protocol::nil_evmpp);
    }
    static_call_result result {};
    result.success = 2;
    BOOST_CHECK_THROW(result.fields<field::value_type>(), std::invalid_argument);
    result.success = 0;
    result.entry_gas = std::size_t(field::modulus);
    BOOST_CHECK_THROW(result.fields<field::value_type>(), std::invalid_argument);
}
