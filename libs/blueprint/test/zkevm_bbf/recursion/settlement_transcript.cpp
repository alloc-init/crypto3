#define BOOST_TEST_MODULE blueprint_settlement_transcript

#include <algorithm>
#include <queue>
#include <vector>
#include <boost/test/unit_test.hpp>
#include <nil/blueprint/zkevm_bbf/ethereum_l1_proof.hpp>
#include <nil/blueprint/zkevm_bbf/recursion/settlement_transcript.hpp>
#include "../circuit_test_fixture.hpp"

namespace {
    using namespace nil::blueprint::bbf;
    namespace settlement = ethereum_l1_proof_detail;
    using field = settlement::field;
    using hash = settlement::hash;
    using step = zkevm_recursion::settlement_transcript_step<field, GenerationStage::assignment>;
    using step_builder = circuit_builder<field, zkevm_recursion::settlement_transcript_step>;

    hash::digest_type absorb(const hash::digest_type &state, const hash::digest_type &commitment) {
        std::vector<std::uint8_t> bytes(state.begin(), state.end());
        bytes.insert(bytes.end(), commitment.begin(), commitment.end());
        return nil::crypto3::hash<hash>(bytes);
    }

    template<typename Child>
    step::input_type settlement_inputs() {
        Child child;
        auto table = child.get_presets();
        auto desc = table.get_description();
        desc.usable_rows_amount = table.rows_amount();
        desc.rows_amount = settlement::snark::basic_padding(table);
        settlement::scheme pcs(settlement::fri(desc.rows_amount));
        const auto pub = settlement::preprocessor::process(child.get_circuit(), table.public_table(), desc, pcs, 10);
        const auto &vk = pub.common_data->vk;

        // Use the verification key and the same transcript setup as the actual
        // settlement verifier. Capture the full digest separately, since the
        // native challenge API exposes only its reduction modulo Fr.
        const std::vector<std::uint8_t> empty;
        settlement::scheme::transcript_type transcript(empty);
        transcript(vk.constraint_system_with_params_hash);
        transcript(vk.fixed_values_commitment);
        std::queue<field::value_type> challenges;
        pcs.fill_challenge_queue_for_setup(transcript, challenges);
        BOOST_REQUIRE_EQUAL(challenges.size(), 1);
        const hash::digest_type initial = nil::crypto3::hash<hash>(empty);
        const auto previous = absorb(initial, vk.constraint_system_with_params_hash);
        const hash::digest_type next = nil::crypto3::hash<hash>(absorb(previous, vk.fixed_values_commitment));
        step::input_type in;
        std::copy(previous.begin(), previous.end(), in.previous_state.begin());
        std::copy(vk.fixed_values_commitment.begin(), vk.fixed_values_commitment.end(), in.commitment.begin());
        std::copy(next.begin(), next.end(), in.next_state.begin());
        in.challenge = challenges.front();
        return in;
    }
}    // namespace

BOOST_GLOBAL_FIXTURE(zkEVMGlobalFixture);
BOOST_FIXTURE_TEST_CASE(transfer_and_contract_call_setup_challenges, CircuitTestFixture) {
    step_builder builder;
    for (const auto &in : {settlement_inputs<settlement::builder>(), settlement_inputs<settlement::call_builder>()}) {
        auto [assignment, component, desc] = builder.assign(in);
        BOOST_REQUIRE(builder.is_satisfied(assignment, {.thread_pool_size = 2}));

        // Each declared input and output must be linked to the calculated hash.
        for (std::size_t row : {0, 32, 64, 96}) {
            auto &cell = assignment.public_input(0, row);
            cell += 1;
            BOOST_CHECK(!builder.is_satisfied(assignment, {.thread_pool_size = 2}));
            cell -= 1;
        }
        if (generate_proof) {
            proof_public_input<field> expected(1);
            for (const auto *word : {&in.previous_state, &in.commitment, &in.next_state})
                expected[0].insert(expected[0].end(), word->begin(), word->end());
            expected[0].push_back(in.challenge);
            auto altered = expected;
            altered[0].back() += 1;
            BOOST_REQUIRE(
                check_proof<field>(builder.get_circuit(), assignment, desc, {{expected, true}, {altered, false}}));
        }
    }
}
