#define BOOST_TEST_MODULE blueprint_zkevm_block_context

#include <algorithm>
#include <limits>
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
    using namespace nil::blueprint::bbf::zkevm_small_field;
    using field = nil::crypto3::algebra::fields::babybear;
    using evm = zkevm_with_authenticated_bytecode<field, GenerationStage::assignment>;

    class block_loader : public opcode_tester_block_loader {
        execution_block_context context;

    public:
        block_loader(const zkevm_opcode_tester &program, execution_block_context context) :
            opcode_tester_block_loader(program), context(context) {
        }

        zkevm_block load_block() override {
            auto result = opcode_tester_block_loader::load_block();
            result.number = context.number;
            result.timestamp = context.timestamp;
            return result;
        }
    };
}    // namespace

BOOST_AUTO_TEST_CASE(number_timestamp_push_the_verifier_supplied_block_context) {
    const execution_block_context expected {std::numeric_limits<std::size_t>::max() - 3,
                                            (zkevm_word_type(0xabcd) << 240) + 0x1234};
    zkevm_opcode_tester program;
    program.push_opcode(zkevm_opcode::NUMBER);
    program.push_opcode(zkevm_opcode::TIMESTAMP);
    program.push_opcode(zkevm_opcode::STOP);

    block_loader loader(program, expected);
    zkevm_basic_input_generator trace((abstract_block_loader *)&loader);
    BOOST_REQUIRE(trace.get_execution_status());

    evm::input_type input {};
    input.rlc_challenge = 7;
    input.block_context = expected.limbs<field::value_type>();
    input.bytecodes = trace.bytecodes();
    input.rw_operations = trace.short_rw_operations();
    input.state_operations = trace.state_operations();
    input.copy_events = trace.copy_events();
    input.zkevm_states = trace.zkevm_states();
    input.timeline = trace.timeline();

    for (const auto op : {zkevm_opcode::NUMBER, zkevm_opcode::TIMESTAMP}) {
        const auto step = std::find_if(input.zkevm_states.begin(), input.zkevm_states.end(),
                                       [&](const auto &row) { return row.opcode() == opcode_to_number(op); });
        BOOST_REQUIRE(step != input.zkevm_states.end());
        const auto &next = *std::next(step);
        BOOST_CHECK_EQUAL(next.gas() + 2, step->gas());
        BOOST_CHECK_EQUAL(next.pc(), step->pc() + 1);
        BOOST_CHECK_EQUAL(next.rw_counter(), step->rw_counter() + 1);
        BOOST_CHECK_EQUAL(next.stack_size(), step->stack_size() + 1);
        const auto write = std::find_if(input.rw_operations.begin(), input.rw_operations.end(), [&](const auto &row) {
            return row.op == rw_operation_type::stack && row.id == step->call_id() && row.is_write &&
                   row.rw_counter == step->rw_counter() && row.address == step->stack_size();
        });
        BOOST_REQUIRE(write != input.rw_operations.end());
        BOOST_CHECK_EQUAL(write->value,
                          op == zkevm_opcode::NUMBER ? zkevm_word_type(expected.number) : expected.timestamp);
    }

    using arg = std::size_t;
    circuit_builder<field, zkevm_with_authenticated_bytecode, arg, arg, arg, arg, arg, arg, arg, arg, arg, arg, arg,
                    call_frame_limits, arg, block_context_mode>
        // Include every optional opcode family so circuit construction checks their local degree budgets.
        builder(64, 8, 2, 2, 1, 64, 32, 1, 2, 1, 128, {.frames = 1}, 1, block_context_mode::public_input);
    {
        auto [assignment, component, description] = builder.assign(input);
        const auto statement = expected.public_inputs<field>(input.rlc_challenge);
        BOOST_REQUIRE_EQUAL(statement.size(), 1);
        BOOST_REQUIRE_EQUAL(statement.front().size(), 21);
        BOOST_REQUIRE_GE(assignment.public_input(0).size(), statement.front().size());
        BOOST_CHECK(std::equal(statement.front().begin(), statement.front().end(), assignment.public_input(0).begin()));
        BOOST_REQUIRE(builder.is_satisfied(assignment, {.thread_pool_size = 2}));
    }
    for (const auto changed_limb : {std::size_t(0), execution_block_context::number_limbs}) {
        input.block_context->at(changed_limb) -= 1;
        auto [assignment, component, description] = builder.assign(input);
        BOOST_CHECK(!builder.is_satisfied(assignment, {.thread_pool_size = 2}));
        input.block_context->at(changed_limb) += 1;
    }
    input.block_context.reset();
    BOOST_CHECK_THROW(builder.assign(input), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(block_context_requires_a_public_statement_and_constrained_rw) {
    const auto disabled = get_opcode_implementations<field>();
    BOOST_CHECK(!disabled.contains(zkevm_opcode::NUMBER));
    BOOST_CHECK(!disabled.contains(zkevm_opcode::TIMESTAMP));
    BOOST_CHECK_THROW(
        evm::get_minimal_requirements(64, 8, 2, 2, 0, 64, 32, 1, 2, 0, 0, {}, 0, block_context_mode::public_input),
        std::invalid_argument);
}
