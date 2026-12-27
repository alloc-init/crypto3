#define BOOST_TEST_MODULE blueprint_zkevm_context_word

#include <algorithm>
#include <boost/test/unit_test.hpp>
#include <nil/crypto3/algebra/curves/alt_bn128.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/alt_bn128.hpp>
#include <nil/crypto3/algebra/fields/babybear/base_field.hpp>
#include <nil/blueprint/bbf/circuit_builder.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/circuits/zkevm.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/circuits/zkevm.hpp>
#include <nil/blueprint/zkevm_bbf/input_generators/basic_input_generator.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/opcode_tester.hpp>

namespace {
    using namespace nil::blueprint;
    using namespace nil::blueprint::bbf;
    using bn254 = nil::crypto3::algebra::curves::alt_bn128_254::scalar_field_type;
    using babybear = nil::crypto3::algebra::fields::babybear;
    using n = std::size_t;
    const zkevm_word_type payment = (zkevm_word_type(1) << 253) + (zkevm_word_type(1) << 131) + 71;

    class payment_loader : public opcode_tester_block_loader {
    public:
        using opcode_tester_block_loader::opcode_tester_block_loader;
        std::tuple<zkevm_transaction, std::map<zkevm_word_type, zkevm_account>, std::set<zkevm_word_type>>
            load_transaction(n index) override {
            auto [tx, accounts, existing] = opcode_tester_block_loader::load_transaction(index);
            tx.value = payment;
            accounts.at(tx.from).balance += payment;
            return {tx, accounts, existing};
        }
    };

    template<typename Field, template<typename, GenerationStage> class Executor, typename Builder>
    void check_context_word(Builder &builder) {
        zkevm_opcode_tester program;
        program.push_opcode(zkevm_opcode::CALLVALUE);
        program.push_opcode(zkevm_opcode::STOP);
        payment_loader loader(program);
        zkevm_basic_input_generator trace((abstract_block_loader *)(opcode_tester_block_loader *)&loader);
        BOOST_REQUIRE(trace.get_execution_status());
        typename Executor<Field, GenerationStage::assignment>::input_type input;
        input.rlc_challenge = 7;
        input.bytecodes = trace.bytecodes();
        input.rw_operations = trace.short_rw_operations();
        input.copy_events = trace.copy_events();
        input.state_operations = trace.state_operations();
        input.zkevm_states = trace.zkevm_states();
        if constexpr (std::is_same_v<Field, bn254>) {
            input.keccak_buffers = trace.keccaks();
            input.exponentiations = trace.exponentiations();
        }
        const auto step = std::find_if(input.zkevm_states.begin(), input.zkevm_states.end(), [](const auto &s) {
            return s.opcode() == opcode_to_number(zkevm_opcode::CALLVALUE);
        });
        BOOST_REQUIRE(step != input.zkevm_states.end());
        BOOST_REQUIRE_EQUAL(step->call_context_value(), payment);
        const auto stack = std::find_if(input.rw_operations.begin(), input.rw_operations.end(), [&](const auto &row) {
            return row.op == rw_operation_type::stack && row.is_write && row.rw_counter == step->rw_counter();
        });
        const auto header = std::find_if(input.rw_operations.begin(), input.rw_operations.end(), [&](const auto &row) {
            return row.op == rw_operation_type::call_context && row.id == step->call_id() &&
                   row.address == std::size_t(call_context_field::call_context_value);
        });
        BOOST_REQUIRE(stack != input.rw_operations.end());
        BOOST_REQUIRE(header != input.rw_operations.end());
        BOOST_REQUIRE_EQUAL(stack->value, payment);
        BOOST_REQUIRE_EQUAL(header->value, payment);
        const auto satisfied = [&] {
            auto [assignment, component, description] = builder.assign(input);
            return builder.is_satisfied(assignment, {.thread_pool_size = 1});
        };
        BOOST_REQUIRE(satisfied());
        stack->value ^= zkevm_word_type(1) << 253;
        BOOST_CHECK(!satisfied());
        stack->value = payment;
        header->value ^= 1;
        BOOST_CHECK(!satisfied());
        if constexpr (std::is_same_v<Field, bn254>) {
            header->value = payment;
            const auto before = *step;
            for (const auto reserved : {zkevm_opcode::start_call, zkevm_opcode::end_call}) {
                *step = zkevm_state(before.call_id(), before.bytecode_hash(), before.pc(), opcode_to_number(reserved),
                                    before.stack_size(), before.memory_size(), before.gas(), before.rw_counter());
                BOOST_CHECK_THROW(builder.assign(input), std::invalid_argument);
            }
        }
    }

    BOOST_AUTO_TEST_CASE(bn254_context_word) {
        circuit_builder<bn254, zkevm_big_field::zkevm, n, n, n, n, n, n> builder(64, 16, 128, 16, 32, 64);
        check_context_word<bn254, zkevm_big_field::zkevm>(builder);
    }

    BOOST_AUTO_TEST_CASE(bn254_hash_log_and_empty_return_ranges) {
        circuit_builder<bn254, zkevm_big_field::zkevm, n, n, n, n, n, n> builder(128, 32, 192, 8, 128, 96);
        for (auto halt : {zkevm_opcode::RETURN, zkevm_opcode::REVERT}) {
            zkevm_opcode_tester program;
            program.push_opcode(zkevm_opcode::PUSH1, 1u);
            program.push_opcode(zkevm_opcode::PUSH1, 0u);
            program.push_opcode(zkevm_opcode::KECCAK256);
            program.push_opcode(zkevm_opcode::PUSH1, 1u);
            program.push_opcode(zkevm_opcode::PUSH1, 0u);
            program.push_opcode(zkevm_opcode::LOG1);
            program.push_opcode(zkevm_opcode::PUSH1, 0u);
            program.push_opcode(zkevm_opcode::PUSH32, zkevm_word_type(1) << 241);
            program.push_opcode(halt);
            opcode_tester_block_loader loader(program);
            zkevm_basic_input_generator trace((abstract_block_loader *)&loader);
            BOOST_REQUIRE(trace.get_execution_status());
            zkevm_big_field::zkevm<bn254, GenerationStage::assignment>::input_type input;
            input.rlc_challenge = 7;
            input.bytecodes = trace.bytecodes();
            input.rw_operations = trace.short_rw_operations();
            input.copy_events = trace.copy_events();
            input.state_operations = trace.state_operations();
            input.zkevm_states = trace.zkevm_states();
            input.keccak_buffers = trace.keccaks();
            input.exponentiations = trace.exponentiations();
            auto [assignment, component, description] = builder.assign(input);
            BOOST_REQUIRE(builder.is_satisfied(assignment, {.thread_pool_size = 1}));
            const auto hash = std::find_if(input.zkevm_states.begin(), input.zkevm_states.end(), [](const auto &state) {
                return state.opcode() == opcode_to_number(zkevm_opcode::KECCAK256);
            });
            BOOST_REQUIRE(hash != input.zkevm_states.end());
            const auto written =
                std::find_if(input.rw_operations.begin(), input.rw_operations.end(), [&](const auto &row) {
                    return row.op == rw_operation_type::stack && row.is_write &&
                           row.rw_counter == hash->rw_counter() + 3;
                });
            BOOST_REQUIRE(written != input.rw_operations.end());
            BOOST_REQUIRE_EQUAL(written->value, nil::blueprint::zkevm_keccak_hash(std::vector<std::uint8_t> {0}));
            written->value ^= 1;
            auto [changed, ignored, changed_description] = builder.assign(input);
            BOOST_CHECK(!builder.is_satisfied(changed, {.thread_pool_size = 1}));
        }
    }

    BOOST_AUTO_TEST_CASE(babybear_context_word) {
        circuit_builder<babybear, zkevm_small_field::zkevm, n, n, n, n, n, n, n, n, n> builder(64, 8, 1, 4, 0, 16, 64,
                                                                                               0, 0);
        check_context_word<babybear, zkevm_small_field::zkevm>(builder);
    }
}    // namespace
