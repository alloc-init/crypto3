#define BOOST_TEST_MODULE blueprint_plonk_opcodes_test_stop

#include <algorithm>
#include <array>
#include <iterator>
#include <numeric>

#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/fields/arithmetic_params/babybear.hpp>
#include <nil/crypto3/algebra/fields/babybear/base_field.hpp>
#include <nil/blueprint/bbf/circuit_builder.hpp>
#include <nil/blueprint/zkevm_bbf/input_generators/basic_input_generator.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/opcode_tester.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/stop.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/bytecode.hpp>

namespace {
    using namespace nil::blueprint::bbf;
    namespace small = zkevm_small_field;
    using field_type = nil::crypto3::algebra::fields::babybear;

    struct stop_trace {
        zkevm_state before;
        zkevm_state after;
        zkevm_keccak_buffers bytecodes;
        short_rw_operations_vector rw_operations;
    };

    template<typename FieldType, GenerationStage stage>
    class stop_test_component {
        using base = generic_component<FieldType, stage>;
        using context_type = typename base::context_type;
        using bytecode_table = small::bytecode_table<FieldType, stage>;
        using rw_table = small::rw_256_table<FieldType, stage>;
        using state = small::state_vars<FieldType, stage>;

        static constexpr std::size_t opcode_columns = 38;
        static constexpr std::size_t bytecode_column = opcode_columns + 8;
        static constexpr std::size_t bytecode_rows = 8;
        static constexpr std::size_t rw_rows = 32;

    public:
        using table_params = typename base::table_params;
        using TYPE = typename base::TYPE;
        using input_type = std::conditional_t<stage == GenerationStage::assignment, stop_trace, std::monostate>;

        static table_params get_minimal_requirements() {
            return {bytecode_column + bytecode_table::get_witness_amount() + rw_table::get_witness_amount(1), 0, 0,
                    rw_rows};
        }

        static void allocate_public_inputs(context_type &, input_type &) {
        }

        stop_test_component(context_type &context, const input_type &input) {
            std::vector<std::size_t> opcode_area(opcode_columns);
            std::iota(opcode_area.begin(), opcode_area.end(), 0);
            std::vector<std::size_t> bytecode_area(bytecode_table::get_witness_amount());
            std::iota(bytecode_area.begin(), bytecode_area.end(), bytecode_column);
            std::vector<std::size_t> rw_area(rw_table::get_witness_amount(1));
            std::iota(rw_area.begin(), rw_area.end(), bytecode_column + bytecode_area.size());
            auto opcode_context = context.subcontext(opcode_area, 1, 1);
            auto bytecode_context = context.subcontext(bytecode_area, 0, bytecode_rows);
            auto rw_context = context.subcontext(rw_area, 0, rw_rows);

            typename bytecode_table::input_type bytecodes {};
            typename rw_table::input_type rw_operations {};
            std::vector<state> states(3);
            if constexpr (stage == GenerationStage::assignment) {
                bytecodes = input.bytecodes;
                rw_operations = input.rw_operations;
                const auto snapshot = [](const zkevm_state &trace) -> state {
                    return {trace.call_id(),
                            1,
                            trace.pc(),
                            trace.opcode(),
                            trace.gas(),
                            trace.stack_size(),
                            (trace.memory_size() + 31) / 32,
                            trace.rw_counter()};
                };
                states[1] = snapshot(input.before);
                states[2] = snapshot(input.after);
            }
            for (std::size_t row = 1; row <= 2; ++row) {
                auto &snapshot = states[row];
                std::array<TYPE *, 8> values = {&snapshot.call_id,     &snapshot.bytecode_id, &snapshot.pc,
                                                &snapshot.opcode,      &snapshot.gas,         &snapshot.stack_size,
                                                &snapshot.memory_size, &snapshot.rw_counter};
                for (std::size_t i = 0; i < values.size(); ++i) {
                    context.allocate(*values[i], opcode_columns + i, row, column_type::witness);
                }
            }

            bytecode_table code(bytecode_context, bytecodes, bytecode_rows);
            rw_table rw(rw_context, rw_operations, rw_rows, 1);
            small::zkevm_stop_operation<FieldType> stop;
            if constexpr (stage == GenerationStage::assignment) {
                stop.fill_context(opcode_context, input.before);
            } else {
                stop.fill_context(opcode_context, small::zkevm_state_vars<FieldType>(states, 1));
            }
        }
    };

    stop_trace make_stop_trace(const std::vector<std::uint8_t> &bytecode, std::size_t pc, bool nested) {
        const auto hash = zkevm_keccak_hash(bytecode);
        const auto successor = nested ? zkevm_opcode::end_call : zkevm_opcode::end_transaction;
        stop_trace trace {
            {1, hash, pc, opcode_to_number(zkevm_opcode::STOP), 2, 64, 900, 20},
            {1, hash, nested ? pc : 0, opcode_to_number(successor), nested ? 2u : 0u, nested ? 64u : 0u, 900, 20},
            {},
            {}};
        const std::size_t depth = nested ? 3 : 2;
        trace.before.load_size_t_field(zkevm_state_size_t_field::depth, depth);
        trace.before.load_size_t_field(zkevm_state_size_t_field::bytecode_size, bytecode.size());
        trace.bytecodes.new_buffer(bytecode);
        trace.rw_operations.push_back(call_context_header_operation(1, call_context_field::depth, depth));
        trace.rw_operations.push_back(call_context_header_operation(1, call_context_field::returndata_size, 0));
        trace.rw_operations.push_back(call_context_header_operation(1, call_context_field::call_status, 1));
        return trace;
    }

    using builder_type = circuit_builder<field_type, stop_test_component>;
}    // namespace

BOOST_AUTO_TEST_CASE(stop_checks_opcode_boundaries) {
    builder_type builder;
    const auto accepts = [&](const stop_trace &trace) {
        auto [assignment, component, description] = builder.assign(trace);
        return builder.is_satisfied(assignment, {.thread_pool_size = 1});
    };
    const std::vector<std::uint8_t> code = {0x60, 0x00, 0x00};
    BOOST_CHECK(accepts(make_stop_trace(code, 2, false)));
    BOOST_CHECK(accepts(make_stop_trace(code, 3, true)));
    BOOST_CHECK(accepts(make_stop_trace(code, 4, true)));
    BOOST_CHECK(accepts(make_stop_trace({}, 0, false)));
    BOOST_CHECK(!accepts(make_stop_trace(code, 0, false)));
    BOOST_CHECK(!accepts(make_stop_trace(code, 1, false)));

    auto [assignment, component, description] = builder.assign(make_stop_trace(code, 1, false));
    // Try to encode a negative distance as a field element.
    assignment.witness(33, 1) = 0;
    assignment.witness(34, 1) = -field_type::value_type(2);
    BOOST_CHECK(!builder.is_satisfied(assignment, {.thread_pool_size = 1}));
}

BOOST_AUTO_TEST_CASE(stop_matches_a_generated_transaction_trace) {
    zkevm_opcode_tester program;
    program.push_opcode(zkevm_opcode::PUSH1, 0x42u);
    program.push_opcode(zkevm_opcode::STOP);
    opcode_tester_block_loader loader(program);
    zkevm_basic_input_generator trace((abstract_block_loader *)&loader);
    BOOST_REQUIRE(trace.get_execution_status());

    const auto states = trace.zkevm_states();
    const auto stop = std::find_if(states.begin(), states.end(), [](const auto &state) {
        return state.opcode() == opcode_to_number(zkevm_opcode::STOP);
    });
    BOOST_REQUIRE(stop != states.end());
    const auto end = std::next(stop);
    BOOST_REQUIRE(end != states.end());
    BOOST_CHECK_EQUAL(stop->pc(), 2);
    BOOST_CHECK_EQUAL(stop->stack_size(), 1);
    BOOST_CHECK_EQUAL(end->opcode(), opcode_to_number(zkevm_opcode::end_transaction));

    builder_type builder;
    auto [assignment, component, description] =
        builder.assign({*stop, *end, trace.bytecodes(), trace.short_rw_operations()});
    BOOST_CHECK(builder.is_satisfied(assignment, {.thread_pool_size = 1}));
}

BOOST_AUTO_TEST_CASE(stop_checks_success_and_the_halt_transition) {
    builder_type builder;
    auto trace = make_stop_trace({0x00}, 0, false);
    auto [assignment, component, description] = builder.assign(trace);
    BOOST_REQUIRE(builder.is_satisfied(assignment, {.thread_pool_size = 1}));

    trace.rw_operations.back().value = 0;
    auto [failed_call, failed_component, failed_description] = builder.assign(trace);
    BOOST_CHECK(!builder.is_satisfied(failed_call, {.thread_pool_size = 1}));
    trace.rw_operations.back().value = 1;
    trace.rw_operations[trace.rw_operations.size() - 2].value = 1;
    auto [nonempty_return, nonempty_component, nonempty_description] = builder.assign(trace);
    BOOST_CHECK(!builder.is_satisfied(nonempty_return, {.thread_pool_size = 1}));

    assignment.witness(38 + 3, 2) = opcode_to_number(zkevm_opcode::end_call);
    BOOST_CHECK(!builder.is_satisfied(assignment, {.thread_pool_size = 1}));
    assignment.witness(38 + 3, 2) = opcode_to_number(zkevm_opcode::end_transaction);
    assignment.witness(38 + 4, 2) += 1;
    BOOST_CHECK(!builder.is_satisfied(assignment, {.thread_pool_size = 1}));
}
