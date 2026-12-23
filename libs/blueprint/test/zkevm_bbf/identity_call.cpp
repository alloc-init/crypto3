#define BOOST_TEST_MODULE blueprint_zkevm_bbf_identity_call

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <numeric>
#include <tuple>
#include <vector>

#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/fields/arithmetic_params/babybear.hpp>
#include <nil/crypto3/algebra/fields/babybear/base_field.hpp>
#include <nil/blueprint/bbf/circuit_builder.hpp>
#include <nil/blueprint/zkevm_bbf/input_generators/basic_input_generator.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/opcode_tester.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/circuits/zkevm.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/precompiles/identity_calls.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/call_copy.hpp>

#include "circuit_test_fixture.hpp"

using namespace nil::blueprint;
using namespace nil::blueprint::bbf;
using namespace nil::blueprint::bbf::zkevm_small_field;

BOOST_GLOBAL_FIXTURE(zkEVMGlobalFixture);

namespace {
    template<typename FieldType, GenerationStage stage>
    class call_data_test : public generic_component<FieldType, stage> {
        using base = generic_component<FieldType, stage>;
        using typename base::context_type;
        using rw_type = rw_8_table<FieldType, stage>;
        using identity_type = precompiles::identity_calls<FieldType, stage>;
        using copy_type = call_copy<FieldType, stage>;

        static constexpr std::size_t rw_rows = 64;
        static constexpr std::size_t max_calls = 2;
        static constexpr std::size_t max_call_bytes = 4;
        static constexpr std::size_t copy_rows = 16;

    public:
        using typename base::table_params;

        struct input_type {
            typename rw_type::input_type rw;
            typename identity_type::input_type identity_calls;
            typename copy_type::input_type copies;
        };

        static table_params get_minimal_requirements() {
            const auto identities = identity_type::get_minimal_requirements(max_calls, max_call_bytes);
            const auto copies = copy_type::get_minimal_requirements(copy_rows);
            return {rw_type::get_witness_amount(1) + identities.witnesses + copies.witnesses, 0, 0, rw_rows};
        }

        static void allocate_public_inputs(context_type &, input_type &) {
        }

        call_data_test(context_type &context, const input_type &input) : base(context, false) {
            std::vector<std::size_t> rw_columns(rw_type::get_witness_amount(1));
            std::iota(rw_columns.begin(), rw_columns.end(), std::size_t(0));
            auto rw_context = context.subcontext(rw_columns, 0, rw_rows);
            rw_type rw(rw_context, input.rw, rw_rows, 1);

            const auto identities = identity_type::get_minimal_requirements(max_calls, max_call_bytes);
            std::vector<std::size_t> identity_columns(identities.witnesses);
            std::iota(identity_columns.begin(), identity_columns.end(), rw_columns.size());
            auto identity_context = context.subcontext(identity_columns, 0, identities.rows);
            identity_type identities_producer(identity_context, input.identity_calls, max_calls, max_call_bytes);

            const auto copies = copy_type::get_minimal_requirements(copy_rows);
            std::vector<std::size_t> copy_columns(copies.witnesses);
            std::iota(copy_columns.begin(), copy_columns.end(), rw_columns.size() + identity_columns.size());
            auto copy_context = context.subcontext(copy_columns, 0, copies.rows);
            copy_type copy_producer(copy_context, input.copies, copy_rows);
        }
    };

    using field = nil::crypto3::algebra::fields::babybear;
    using test_circuit = call_data_test<field, GenerationStage::assignment>;
    using builder_type = circuit_builder<field, call_data_test>;
    const satisfiability_check_options check_options {.thread_pool_size = 1};

    zkevm_opcode_tester make_identity_program(std::size_t gas) {
        zkevm_opcode_tester program;
        program.push_opcode(zkevm_opcode::PUSH1, 0xa7u);
        program.push_opcode(zkevm_opcode::PUSH0);
        program.push_opcode(zkevm_opcode::MSTORE8);    // Argument byte at parent memory offset 0.
        program.push_opcode(zkevm_opcode::PUSH1, 0x55u);
        program.push_opcode(zkevm_opcode::PUSH1, 1u);
        program.push_opcode(zkevm_opcode::MSTORE8);      // Existing output buffer byte at offset 1.
        program.push_opcode(zkevm_opcode::PUSH1, 1u);    // Output length
        program.push_opcode(zkevm_opcode::PUSH1, 1u);    // Output offset
        program.push_opcode(zkevm_opcode::PUSH1, 1u);    // Argument length
        program.push_opcode(zkevm_opcode::PUSH0);        // Argument offset
        program.push_opcode(zkevm_opcode::PUSH0);        // Transfer value
        program.push_opcode(zkevm_opcode::PUSH1, 4u);
        program.push_opcode(zkevm_opcode::PUSH1, gas);
        program.push_opcode(zkevm_opcode::CALL);
        program.push_opcode(zkevm_opcode::STOP);
        return program;
    }
}    // namespace

BOOST_AUTO_TEST_CASE(identity_call_checks_child_streams_and_failure_gas) {
    builder_type builder;
    for (const std::size_t supplied : {20u, 17u}) {
        const bool succeeded = supplied >= 18;
        const auto program = make_identity_program(supplied);
        opcode_tester_block_loader loader(program);
        zkevm_basic_input_generator trace((abstract_block_loader *)&loader);
        BOOST_REQUIRE(trace.get_execution_status());
        BOOST_REQUIRE_EQUAL(trace.identity_calls().size(), 1);
        const auto &event = trace.identity_calls().front();
        BOOST_CHECK_EQUAL(event.gas, supplied);
        BOOST_CHECK((event.calldata == std::vector<std::uint8_t> {0xa7}));

        const auto states = trace.zkevm_states();
        const auto step = std::find_if(states.begin(), states.end(), [](const auto &state) {
            return state.opcode() == opcode_to_number(zkevm_opcode::identity_precompile);
        });
        BOOST_REQUIRE(step != states.end());
        BOOST_REQUIRE(std::next(step) != states.end());
        BOOST_CHECK_EQUAL(step->call_id(), event.call_id);
        BOOST_CHECK_EQUAL(step->gas(), supplied);
        BOOST_CHECK_EQUAL(step->returndatasize(), std::size_t(succeeded));
        BOOST_CHECK_EQUAL(step->additional_input(), std::size_t(succeeded));
        BOOST_CHECK_EQUAL(std::next(step)->opcode(), opcode_to_number(zkevm_opcode::end_call));
        BOOST_CHECK_EQUAL(std::next(step)->gas(), succeeded ? supplied - 18 : 0);
        BOOST_CHECK_EQUAL(std::next(step)->rw_counter(), step->rw_counter() + std::size_t(succeeded));

        test_circuit::input_type input {trace.short_rw_operations(), trace.identity_calls(), trace.copy_events()};
        auto [assignment, component, desc] = builder.assign(input);
        BOOST_CHECK(builder.is_satisfied(assignment, check_options));

        if (succeeded) {
            auto byte = std::find_if(input.rw.begin(), input.rw.end(), [&](const auto &row) {
                return row.op == rw_operation_type::returndata && row.id == event.call_id && row.is_write;
            });
            BOOST_REQUIRE(byte != input.rw.end());
            BOOST_CHECK_EQUAL(byte->value, 0xa7);
            byte->value = 0xff;
        } else {
            input.identity_calls[0].gas = 18;
        }
        auto [forged, forged_component, forged_desc] = builder.assign(input);
        BOOST_CHECK(!builder.is_satisfied(forged, check_options));
    }
}

BOOST_AUTO_TEST_CASE(call_copy_checks_each_byte_and_event_boundary) {
    test_circuit::input_type input;
    auto incoming = call_copy_event(10, 30, 7, 2);
    auto returned = return_copy_event(30, 5, 50, 2);
    auto outgoing = end_call_copy_event(10, 9, 30, 60, 2);
    for (std::size_t i = 0; i < 2; ++i) {
        const std::uint8_t byte = 0xa0 + i;
        incoming.push_byte(byte);
        returned.push_byte(byte);
        outgoing.push_byte(byte);
        input.rw.push_back(memory_rw_operation(10, 7 + i, incoming.src_counter_2 + i, false, byte));
        input.rw.push_back(calldata_rw_operation(30, i, incoming.dst_counter_2 + i, true, byte));
        input.rw.push_back(memory_rw_operation(30, 5 + i, returned.src_counter_2 + i, false, byte));
        input.rw.push_back(returndata_rw_operation(30, i, returned.dst_counter_2 + i, true, byte));
        input.rw.push_back(returndata_rw_operation(30, i, outgoing.src_counter_2 + i, false, byte));
        input.rw.push_back(memory_rw_operation(10, 9 + i, outgoing.dst_counter_2 + i, true, byte));
    }
    input.copies = {incoming, returned, outgoing};

    builder_type builder;
    auto [assignment, component, desc] = builder.assign(input);
    BOOST_CHECK(builder.is_satisfied(assignment, check_options));

    input.rw.back().value = 0x55;
    auto [wrong_byte, wrong_byte_component, wrong_byte_desc] = builder.assign(input);
    BOOST_CHECK(!builder.is_satisfied(wrong_byte, check_options));

    input.rw.back().value = 0xa1;
    input.copies[1].dst_counter_2 += 1;
    auto [wrong_counter, wrong_counter_component, wrong_counter_desc] = builder.assign(input);
    BOOST_CHECK(!builder.is_satisfied(wrong_counter, check_options));
}

BOOST_FIXTURE_TEST_CASE(authenticated_evm_executes_identity_call_and_rejects_forged_bytes, CircuitTestFixture) {
    using evm = zkevm_with_authenticated_bytecode<field, GenerationStage::assignment>;
    const call_frame_limits limits {.frames = 2, .copy_rows = 16, .identity_calls = 2, .identity_input_size = 4};
    auto builder = std::apply(
        [](auto... args) {
            return circuit_builder<field, zkevm_with_authenticated_bytecode, decltype(args)...>(args...);
        },
        std::tuple {64u, 8u, 2u, 2u, 0u, 64u, 32u, 1u, 2u, 0u, 128u, limits});

    for (const std::size_t supplied : {20u, 17u}) {
        const bool succeeded = supplied >= 18;
        const auto program = make_identity_program(supplied);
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
        input.identity_calls = trace.identity_calls();
        BOOST_REQUIRE_EQUAL(input.identity_calls.size(), 1);

        const auto stop = std::find_if(input.zkevm_states.begin(), input.zkevm_states.end(), [](const auto &step) {
            return step.opcode() == opcode_to_number(zkevm_opcode::STOP);
        });
        BOOST_REQUIRE(stop != input.zkevm_states.end());
        const auto last_write =
            std::find_if(input.rw_operations.rbegin(), input.rw_operations.rend(), [&](const auto &row) {
                return row.op == rw_operation_type::memory && row.id == stop->call_id() && row.address == 1 &&
                       row.is_write;
            });
        BOOST_REQUIRE(last_write != input.rw_operations.rend());
        BOOST_CHECK_EQUAL(last_write->value, succeeded ? 0xa7u : 0x55u);
        const auto result = std::find_if(input.rw_operations.begin(), input.rw_operations.end(), [&](const auto &row) {
            return row.op == rw_operation_type::stack && row.id == stop->call_id() && row.is_write &&
                   row.rw_counter + 1 == stop->rw_counter();
        });
        BOOST_REQUIRE(result != input.rw_operations.end());
        BOOST_CHECK_EQUAL(result->value, std::size_t(succeeded));

        auto [assignment, component, desc] = builder.assign(input);
        BOOST_REQUIRE(builder.is_satisfied(assignment, check_options));
        if (succeeded && generate_proof) {
            using proof_field = nil::crypto3::algebra::fields::babybear_fp4;
            const proof_public_input<proof_field> challenge {{7}};
            BOOST_CHECK(check_proof<proof_field>(builder.get_circuit(), assignment, desc, {{challenge, true}}));
        }

        input.identity_calls[0].calldata[0] ^= 1;
        auto [forged, forged_component, forged_desc] = builder.assign(input);
        BOOST_CHECK(!builder.is_satisfied(forged, check_options));
    }
}
