#define BOOST_TEST_MODULE blueprint_nil_poseidon_precompile

#include <boost/algorithm/hex.hpp>
#include <boost/property_tree/json_parser.hpp>
#include <boost/test/unit_test.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/alt_bn128.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/circuits/nil_poseidon_precompile.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/nil_precompiles.hpp>
#include "circuit_test_fixture.hpp"

namespace {
    using namespace nil::blueprint::bbf;
    using field = nil_poseidon::field_type;
    using component = zkevm_big_field::nil_poseidon_precompile<field, GenerationStage::assignment>;
    using builder = circuit_builder<field, zkevm_big_field::nil_poseidon_precompile, std::size_t>;

    std::vector<std::uint8_t> decode(const std::string &text) {
        std::vector<std::uint8_t> bytes;
        boost::algorithm::unhex(text, std::back_inserter(bytes));
        return bytes;
    }
}    // namespace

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
