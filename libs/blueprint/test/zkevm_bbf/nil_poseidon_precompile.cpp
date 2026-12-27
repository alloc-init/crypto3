#define BOOST_TEST_MODULE blueprint_nil_poseidon_precompile

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <vector>

#include <boost/algorithm/hex.hpp>
#include <boost/property_tree/json_parser.hpp>
#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/curves/alt_bn128.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/alt_bn128.hpp>
#include <nil/crypto3/hash/algorithm/hash.hpp>
#include <nil/crypto3/hash/hash_state.hpp>
#include <nil/crypto3/hash/poseidon.hpp>
#include <nil/crypto3/zk/transcript/fiat_shamir.hpp>
#include <nil/blueprint/bbf/components/hashes/poseidon/plonk/poseidon.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/nil_precompiles.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_byte_policy.hpp>

#include "circuit_test_fixture.hpp"

namespace {
    using namespace nil::blueprint::bbf;
    using policy = nil::blueprint::bbf::nil_byte_policy;
    using field = policy::field_type;
    using hash_type = nil::crypto3::hashes::poseidon<policy>;
    template<typename Field, GenerationStage stage>
    using poseidon = nil::blueprint::bbf::components::poseidon<Field, stage, policy>;
    using component = poseidon<field, GenerationStage::assignment>;
    using builder = circuit_builder<field, poseidon, std::size_t>;

    std::vector<std::uint8_t> decode(const std::string &text) {
        std::vector<std::uint8_t> bytes;
        boost::algorithm::unhex(text, std::back_inserter(bytes));
        return bytes;
    }
}    // namespace

BOOST_AUTO_TEST_CASE(nil_byte_policy_chunk_and_frame_boundaries) {
    using field_hash = nil::crypto3::hashes::poseidon<policy::permutation_policy>;
    static_assert(nil::crypto3::hashes::is_poseidon<hash_type>::value);
    static_assert(std::is_same_v<hash_type::permutation_type, field_hash::permutation_type>);
    // Nil d67cbbe8 common.PoseidonHash uses go-iden3-crypto v0.0.16 poseidon.Sum for nonempty input.
    struct test_vector {
        std::size_t size, chunks, frames;
        const char *digest;
    };
    const test_vector vectors[] = {{0, 0, 0, "0000000000000000000000000000000000000000000000000000000000000000"},
                                   {1, 1, 1, "2b3f9eb2d40dbe8de2d7e8134320a365167fb609207dd01eedcd3fbeec8e2df9"},
                                   {30, 1, 1, "13bc43b6bcfca87077db9ff4d8d9932e121f3439b53bbd55c180f080f7dad6bf"},
                                   {31, 1, 1, "0c136dddb31ba027c0cceee16ab9b04445c33c83c303ba138ab8b600d60d5a8e"},
                                   {32, 2, 1, "14fce869964e9bfa076802c680746e8a4193e83def27081b3bc6be1494a2babe"},
                                   {495, 16, 1, "129255cc34e3a81d309aa4311a27f322df3e009362b202b263fa18a2dda31f64"},
                                   {496, 16, 1, "2af5cdfa889e7700454f155426ff8ff1035767df7b6e4b115dd36411f9816128"},
                                   {497, 17, 2, "01e39f4ad81dce3da3cac186df4bc070e3928b42bf626421b6cb3970e8aea6a3"},
                                   {960, 31, 2, "1afeed87a0f5240ef1ec3a0ab117a24ee10ef74b64a497baa54ca77cce93744e"},
                                   {961, 31, 2, "165474ac41b54ed81a0327017082bbe0d814a72afe033bf799b2cbedf6094a25"},
                                   {962, 32, 3, "22d9c9bb3599e0423d18ff2ec201f4a1e7c393a86d0a901c71002ccf6554c6bb"}};

    std::vector<std::uint8_t> message;
    nil::crypto3::accumulator_set<hash_type> stream;
    for (const auto &[size, chunks, frames, expected] : vectors) {
        BOOST_TEST_CONTEXT("input bytes = " << size) {
            BOOST_CHECK_EQUAL(policy::chunk_count(size), chunks);
            BOOST_CHECK_EQUAL(policy::frame_count(size), frames);
            const auto offset = message.size();
            while (message.size() < size)
                message.push_back(static_cast<std::uint8_t>(message.size() + 1));
            const hash_type::digest_type digest = nil::crypto3::hash<hash_type>(message);
            BOOST_CHECK_EQUAL(std::to_string(digest), expected);

            // Read each prefix twice before continuing the same stream across chunk and frame boundaries.
            nil::crypto3::hash<hash_type>(message.begin() + offset, message.end(), stream);
            const auto first = nil::crypto3::accumulators::extract::hash<hash_type>(stream);
            BOOST_CHECK_EQUAL(std::to_string(first), expected);
            BOOST_CHECK(nil::crypto3::accumulators::extract::hash<hash_type>(stream) == first);
        }
    }
}

BOOST_AUTO_TEST_CASE(nil_byte_policy_rejects_partial_final_bytes) {
    nil::crypto3::accumulator_set<hash_type> stream;
    stream(hash_type::word_type {0x80}, nil::crypto3::accumulators::bits = 1);
    BOOST_CHECK_THROW(nil::crypto3::accumulators::extract::hash<hash_type>(stream), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(nil_byte_policy_uses_byte_transcript) {
    using challenge_field = nil::crypto3::algebra::curves::alt_bn128_254::scalar_field_type;
    nil::crypto3::zk::transcript::fiat_shamir_heuristic_sequential<hash_type> tr(std::array<std::uint8_t, 3> {1, 2, 3});
    tr(std::array<std::uint8_t, 3> {0xfe, 0xdc, 0xba});
    // Nil common.PoseidonHash applied as H(H(H(0x010203) || 0xfedcba)).
    BOOST_CHECK_EQUAL(tr.challenge<challenge_field>(),
                      challenge_field::value_type(
                          0x1a0d5dbd9dbc0c8db7da37d73803644da20d9a76da1a1d8aff638b518ba9ca7e_cppui_modular254));
}

BOOST_FIXTURE_TEST_CASE(pinned_node_poseidon_calls, CircuitTestFixture) {
    boost::property_tree::ptree fixture;
    boost::property_tree::read_json(std::string(TEST_DATA_DIR) + "nil_poseidon_precompile/vectors.json", fixture);
    BOOST_REQUIRE_EQUAL(fixture.get<std::string>("revision"), "d67cbbe8e86d8703f29f2bdb26e106912ae78c01");
    bool saw_empty = false, saw_multiple_frames = false, saw_failure = false;
    for (const auto &item : fixture.get_child("cases")) {
        const auto &v = item.second;
        BOOST_TEST_CONTEXT(v.get<std::string>("name")) {
            std::array<std::uint8_t, 20> address {};
            BOOST_REQUIRE_EQUAL(v.get<unsigned>("address"), 0xd5);
            address.back() = 0xd5;
            const auto calldata = decode(v.get<std::string>("input")), output = decode(v.get<std::string>("output"));
            const auto gas = v.get<std::uint64_t>("available"), consumed = v.get<std::uint64_t>("consumed");
            const auto result = evaluate_nil_precompile(address, calldata, gas);
            BOOST_REQUIRE_EQUAL(result.success, v.get<bool>("success"));
            BOOST_CHECK_EQUAL(result.gas, consumed);
            BOOST_CHECK_EQUAL_COLLECTIONS(result.output.begin(), result.output.end(), output.begin(), output.end());
            address.front() = 1;
            BOOST_CHECK_THROW(evaluate_nil_precompile(address, calldata, gas), std::invalid_argument);
            BOOST_CHECK_THROW(nil_poseidon_precompile_public_inputs<field>(address, calldata, gas, consumed, output, 0),
                              std::invalid_argument);
            address.front() = 0;
            const auto payload = nil_poseidon_precompile_payload(calldata, gas);
            if (!result.success) {
                saw_failure = true;
                BOOST_CHECK(!payload);
                BOOST_CHECK_THROW(
                    nil_poseidon_precompile_public_inputs<field>(address, calldata, gas, consumed, output, 0),
                    std::invalid_argument);
                continue;
            }
            BOOST_REQUIRE(payload);
            const auto size = payload->size();
            const auto expected =
                nil_poseidon_precompile_public_inputs<field>(address, calldata, gas, consumed, output, size);
            BOOST_CHECK_THROW(
                nil_poseidon_precompile_public_inputs<field>(address, calldata, gas, consumed + 1, output, size),
                std::invalid_argument);
            BOOST_CHECK_THROW(
                nil_poseidon_precompile_public_inputs<field>(address, calldata, gas, consumed, output, size + 1),
                std::invalid_argument);
            BOOST_CHECK_THROW(nil_poseidon_precompile_public_inputs<field>(address, calldata, gas, consumed, {}, size),
                              std::invalid_argument);
            if (size == 0 && saw_empty)
                continue;
            saw_empty |= size == 0;
            saw_multiple_frames |= size == 497;
            component::input_type input {};
            input.payload.assign(payload->begin(), payload->end());
            std::copy(output.begin(), output.end(), input.output.begin());
            builder b(size);
            auto [assignment, proof_component, desc] = b.assign(input);
            BOOST_REQUIRE(b.is_satisfied(assignment, {.thread_pool_size = 1}));
            if (generate_proof && (size == 0 || size == 497)) {
                auto changed_output = expected, changed_data = expected;
                changed_output.front().back() += 1;
                changed_data.front().front() += 1;
                BOOST_CHECK(check_proof<field>(b.get_circuit(), assignment, desc,
                                               {{expected, true}, {changed_output, false}, {changed_data, false}}));
            }
            input.output.back() += 1;
            auto [forged, _, forged_desc] = b.assign(input);
            BOOST_CHECK(!b.is_satisfied(forged, {.thread_pool_size = 1}));
        }
    }
    BOOST_CHECK(saw_empty);
    BOOST_CHECK(saw_multiple_frames);
    BOOST_CHECK(saw_failure);
}
