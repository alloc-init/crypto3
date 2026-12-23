#define BOOST_TEST_MODULE blueprint_zkevm_block_hash

#include <algorithm>
#include <fstream>
#include <boost/test/unit_test.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/babybear.hpp>
#include <nil/crypto3/algebra/fields/babybear/base_field.hpp>
#include <nil/blueprint/bbf/circuit_builder.hpp>
#include <nil/blueprint/zkevm_bbf/input_generators/basic_input_generator.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/ethereum_l1_json.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/ethereum_paris_block_history.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/opcode_tester.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/circuits/zkevm.hpp>
#include "../circuit_test_fixture.hpp"

namespace {
    using namespace nil::blueprint;
    using namespace nil::blueprint::bbf;
    using namespace nil::blueprint::bbf::zkevm_small_field;
    using field = nil::crypto3::algebra::fields::babybear;
    using evm = zkevm_with_authenticated_bytecode<field, GenerationStage::assignment>;

    class history_loader : public opcode_tester_block_loader {
        std::size_t number_;
        zkevm_word_type parent_, timestamp_;
        std::map<std::size_t, zkevm_word_type> older_;

    public:
        history_loader(const zkevm_opcode_tester &program, std::size_t number, zkevm_word_type parent,
                       std::map<std::size_t, zkevm_word_type> older = {}, zkevm_word_type timestamp = 0) :
            opcode_tester_block_loader(program), number_(number), parent_(parent), timestamp_(timestamp),
            older_(std::move(older)) {
        }

        zkevm_block load_block() override {
            auto result = opcode_tester_block_loader::load_block();
            result.number = number_;
            result.parent_hash = parent_;
            result.timestamp = timestamp_;
            result.old_blocks_hashes = older_;
            return result;
        }
    };

    zkevm_opcode_tester read_heights(const std::vector<zkevm_word_type> &heights, bool include_number = false) {
        zkevm_opcode_tester program;
        if (include_number)
            program.push_opcode(zkevm_opcode::NUMBER);
        for (const auto &height : heights) {
            program.push_opcode(height > UINT32_MAX ? zkevm_opcode::PUSH32 : zkevm_opcode::PUSH4, height);
            program.push_opcode(zkevm_opcode::BLOCKHASH);
        }
        program.push_opcode(zkevm_opcode::STOP);
        return program;
    }
}    // namespace

BOOST_FIXTURE_TEST_CASE(authenticated_mainnet_queries_and_repeated_reads, CircuitTestFixture) {
    std::ifstream file(std::string(TEST_DATA_DIR) + "ethereum_l1_transfer/mainnet.json");
    const auto block = read_ethereum_l1_block(file);
    const auto anchor = ethereum_block_identity("2030f0f12bfc64e7b50e381089b9902f9ccbfebae659dfaf0cbe020f09fd0dc3");
    const auto header = ethereum_rlp::split_list(block.block).at(0);
    const ethereum_paris_block_history history(header, anchor, {block.parent_header});
    const execution_block_context context {history.number(), ethereum_paris_detail::parse_header(header).timestamp};
    const auto n = history.number();
    const zkevm_word_type high_alias = (zkevm_word_type(1) << 200) + n - 1;
    const std::vector<zkevm_word_type> distinct {n - 1, n - 2, n, n + 1, n - 257, high_alias};
    auto reads = distinct;
    reads.push_back(n - 1);
    const auto program = read_heights(reads, true);
    history_loader loader(program, n, history.query(n - 1), {{n - 2, history.query(n - 2)}}, context.timestamp);
    zkevm_basic_input_generator trace((abstract_block_loader *)&loader);
    BOOST_REQUIRE(trace.get_execution_status());

    evm::input_type input {};
    input.rlc_challenge = 7;
    input.block_context = context.limbs<field::value_type>();
    const auto records = history.records(distinct);
    input.block_hash_records = execution_block_hash_records<field::value_type>(records);
    input.bytecodes = trace.bytecodes();
    input.rw_operations = trace.short_rw_operations();
    input.state_operations = trace.state_operations();
    input.copy_events = trace.copy_events();
    input.zkevm_states = trace.zkevm_states();
    input.timeline = trace.timeline();

    std::size_t read_count = 0, first_write = 0;
    for (std::size_t i = 0; i + 1 < input.zkevm_states.size(); ++i) {
        const auto &step = input.zkevm_states[i], &next = input.zkevm_states[i + 1];
        if (step.opcode() != opcode_to_number(zkevm_opcode::BLOCKHASH))
            continue;
        BOOST_REQUIRE_LT(read_count, reads.size());
        const auto &height = reads[read_count];
        const auto result = history.query(height);
        BOOST_CHECK(step.stack_top() == height && step.additional_input() == result);
        BOOST_CHECK_EQUAL(next.gas() + 20, step.gas());
        BOOST_CHECK_EQUAL(next.pc(), step.pc() + 1);
        BOOST_CHECK_EQUAL(next.rw_counter(), step.rw_counter() + 2);
        BOOST_CHECK_EQUAL(next.stack_size(), step.stack_size());
        for (std::size_t write = 0; write < 2; ++write) {
            const auto row = std::find_if(input.rw_operations.begin(), input.rw_operations.end(), [&](const auto &r) {
                return r.op == rw_operation_type::stack && r.id == step.call_id() && r.is_write == bool(write) &&
                       r.rw_counter == step.rw_counter() + write && r.address == step.stack_size() - 1;
            });
            BOOST_REQUIRE(row != input.rw_operations.end());
            BOOST_CHECK(row->value == (write ? result : height));
            if (read_count == 0 && write)
                first_write = std::distance(input.rw_operations.begin(), row);
        }
        ++read_count;
    }
    BOOST_REQUIRE_EQUAL(read_count, reads.size());
    using arg = std::size_t;
    circuit_builder<field, zkevm_with_authenticated_bytecode, arg, arg, arg, arg, arg, arg, arg, arg, arg, arg, arg,
                    call_frame_limits, arg, execution_block_options>
        builder(96, 8, 2, 2, 0, 100, 32, 1, 2, 0, 128, {}, 0, {block_context_mode::public_input, distinct.size()});
    auto [assignment, component, desc] = builder.assign(input);
    BOOST_REQUIRE(builder.is_satisfied(assignment, {.thread_pool_size = 2}));
    if (generate_proof) {
        using proof_field = nil::crypto3::algebra::fields::babybear_fp8;
        auto statement = context.public_inputs<proof_field>(7);
        append_execution_block_hash_records(statement.front(), history.records(distinct));
        auto changed = statement;
        changed.front().at(1 + execution_block_context::limb_count + 16) += 1;
        BOOST_REQUIRE(
            check_proof<proof_field>(builder.get_circuit(), assignment, desc, {{statement, true}, {changed, false}}));
    }
    auto rejected = [&] {
        auto [bad, other, description] = builder.assign(input);
        BOOST_CHECK(!builder.is_satisfied(bad, {.thread_pool_size = 2}));
    };
    input.block_hash_records[0][31] += 1;
    rejected();
    input.block_hash_records[0][31] -= 1;
    input.block_hash_records[0][0] += 1;
    rejected();
    input.block_hash_records[0][0] -= 1;
    history_loader forged_loader(program, n, history.query(n - 1) + 1, {{n - 2, history.query(n - 2)}},
                                 context.timestamp);
    zkevm_basic_input_generator forged((abstract_block_loader *)&forged_loader);
    input.zkevm_states = forged.zkevm_states();
    input.rw_operations = forged.short_rw_operations();
    rejected();
    input.zkevm_states = trace.zkevm_states();
    input.rw_operations = trace.short_rw_operations();
    input.rw_operations[first_write].value += 1;
    rejected();
    input.block_hash_records.pop_back();
    BOOST_CHECK_THROW(builder.assign(input), std::invalid_argument);
    BOOST_CHECK_THROW(execution_block_hash_records<field::value_type>(history.records(reads)), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(trace_window_and_missing_history) {
    const auto program = read_heights({44, 43, 300, 301, (zkevm_word_type(1) << 192) + 299});
    history_loader loader(program, 300, 21, {{44, 42}});
    zkevm_basic_input_generator trace((abstract_block_loader *)&loader);
    BOOST_REQUIRE(trace.get_execution_status());
    std::vector<zkevm_word_type> results;
    for (const auto &step : trace.zkevm_states())
        if (step.opcode() == opcode_to_number(zkevm_opcode::BLOCKHASH))
            results.push_back(step.additional_input());
    BOOST_CHECK((results == std::vector<zkevm_word_type> {42, 0, 0, 0, 0}));
    const auto missing = read_heights({298});
    history_loader incomplete(missing, 300, 21);
    BOOST_CHECK_THROW((zkevm_basic_input_generator((abstract_block_loader *)&incomplete)), std::invalid_argument);
    BOOST_CHECK(!get_opcode_implementations<field>().contains(zkevm_opcode::BLOCKHASH));
    BOOST_CHECK_THROW(
        evm::get_minimal_requirements(64, 8, 2, 2, 0, 64, 32, 1, 2, 0, 0, {}, 0, {block_context_mode::disabled, 1}),
        std::invalid_argument);
    BOOST_CHECK_THROW(
        evm::get_minimal_requirements(64, 8, 2, 2, 0, 64, 32, 1, 2, 0, 128, {}, 0, {block_context_mode::disabled, 65}),
        std::invalid_argument);
}
