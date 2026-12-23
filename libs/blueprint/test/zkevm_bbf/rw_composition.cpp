#define BOOST_TEST_MODULE blueprint_zkevm_rw_composition

#include <algorithm>

#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/fields/arithmetic_params/babybear.hpp>
#include <nil/crypto3/algebra/fields/babybear/base_field.hpp>
#include <nil/blueprint/bbf/circuit_builder.hpp>
#include <nil/blueprint/zkevm_bbf/input_generators/basic_input_generator.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/opcode_tester.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/circuits/zkevm.hpp>

BOOST_AUTO_TEST_CASE(execution_rejects_an_inconsistent_stack_read) {
    using namespace nil::blueprint::bbf;
    using field_type = nil::crypto3::algebra::fields::babybear;
    using EVM = zkevm_small_field::zkevm<field_type, GenerationStage::assignment>;

    zkevm_opcode_tester program;
    program.push_opcode(zkevm_opcode::PUSH1, 1u);
    program.push_opcode(zkevm_opcode::PUSH1, 9u);
    program.push_opcode(zkevm_opcode::SUB);
    program.push_opcode(zkevm_opcode::STOP);

    opcode_tester_block_loader loader(program);
    zkevm_basic_input_generator trace((abstract_block_loader *)&loader);
    BOOST_REQUIRE(trace.get_execution_status());
    EVM::input_type input {};
    input.rlc_challenge = 7;
    input.bytecodes = trace.bytecodes();
    input.rw_operations = trace.short_rw_operations();
    input.copy_events = trace.copy_events();
    input.zkevm_states = trace.zkevm_states();
    input.state_operations = trace.state_operations();
    input.timeline = trace.timeline();

    using arg = std::size_t;
    using Builder = circuit_builder<field_type, zkevm_small_field::zkevm, arg, arg, arg, arg, arg, arg, arg, arg, arg>;
    Builder constrained(40, 4, 3, 2, 4, 16, 24, 0, 40);
    auto [assignment, component, description] = constrained.assign(input);
    BOOST_REQUIRE(constrained.is_satisfied(assignment, {.thread_pool_size = 2}));

    const auto subtract = std::find_if(input.zkevm_states.begin(), input.zkevm_states.end(), [](const auto &step) {
        return step.opcode() == opcode_to_number(zkevm_opcode::SUB);
    });
    BOOST_REQUIRE(subtract != input.zkevm_states.end());
    const auto counter = subtract->rw_counter();
    *subtract = zkevm_state(subtract->call_id(), subtract->bytecode_hash(), subtract->pc(), subtract->opcode(),
                            subtract->stack_size(), subtract->memory_size(), subtract->gas(), counter);
    subtract->load_stack({2, 9}, 2);

    std::size_t modified = 0;
    for (auto &row : input.rw_operations) {
        if (row.op == rw_operation_type::stack && row.rw_counter == counter + 1) {
            row.value = 2;
            ++modified;
        }
        if (row.op == rw_operation_type::stack && row.rw_counter == counter + 2) {
            row.value = 7;
            ++modified;
        }
    }
    BOOST_REQUIRE_EQUAL(modified, 2);

    Builder witness_tables(40, 4, 3, 2, 4, 16, 24, 0, 0);
    auto [local, local_component, local_description] = witness_tables.assign(input);
    BOOST_REQUIRE(witness_tables.is_satisfied(local, {.thread_pool_size = 2}));

    auto [forged, forged_component, forged_description] = constrained.assign(input);
    BOOST_CHECK(!constrained.is_satisfied(forged, {.thread_pool_size = 2}));
}
