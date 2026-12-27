#define BOOST_TEST_MODULE blueprint_nil_legacy_precompiles

#include <cstdint>
#include <set>
#include <string>
#include <vector>

#include <boost/algorithm/hex.hpp>
#include <boost/property_tree/json_parser.hpp>
#include <boost/test/unit_test.hpp>
#include <nil/blueprint/zkevm_bbf/input_generators/precompiles.hpp>

namespace {
    using namespace nil::blueprint::bbf;

    std::vector<std::uint8_t> decode(const std::string &hex) {
        std::vector<std::uint8_t> bytes;
        boost::algorithm::unhex(hex, std::back_inserter(bytes));
        return bytes;
    }
}    // namespace

BOOST_AUTO_TEST_CASE(legacy_trace_evaluators_match_the_pinned_nil_vm) {
    boost::property_tree::ptree vectors;
    boost::property_tree::read_json(std::string(TEST_DATA_DIR) + "nil_legacy_precompiles/vectors.json", vectors);
    BOOST_REQUIRE_EQUAL(vectors.get<std::string>("revision"), "d67cbbe8e86d8703f29f2bdb26e106912ae78c01");
    std::set<unsigned> addresses;
    for (const auto &entry : vectors.get_child("cases")) {
        const auto &v = entry.second;
        const auto name = v.get<std::string>("name");
        BOOST_TEST_CONTEXT(name) {
            const auto address = v.get<unsigned>("address");
            addresses.insert(address);
            const auto id = static_cast<Precompile>(address);
            const auto available = v.get<std::uint64_t>("available");
            const auto consumed = v.get<std::uint64_t>("consumed");
            const bool success = v.get<bool>("success");
            const auto input = decode(v.get<std::string>("input"));
            const auto output = decode(v.get<std::string>("output"));
            const auto native = evaluate_nil_legacy_precompile(id, available, input);
            BOOST_CHECK_EQUAL(native.success, success);
            BOOST_CHECK_EQUAL(native.gas_used, consumed);
            BOOST_CHECK_EQUAL_COLLECTIONS(native.data.begin(), native.data.end(), output.begin(), output.end());
            if (name == "blake2f-17-rounds") {
                BOOST_CHECK_THROW(evaluate_nil_legacy_precompile(id, available, input, {.blake2_rounds = 16}),
                                  ethereum_paris_detail::precompile_capacity_error);
            }
            const auto generic = evaluate_precompile(id, available, input);
            BOOST_CHECK_EQUAL(generic.gas_used, consumed);
            if (name == "modexp-saturated-max-gas") {
                BOOST_CHECK(!generic.success);
                BOOST_CHECK(generic.data.empty());
            } else {
                BOOST_CHECK_EQUAL(generic.success, success);
                BOOST_CHECK_EQUAL_COLLECTIONS(generic.data.begin(), generic.data.end(), output.begin(), output.end());
            }
        }
    }
    BOOST_CHECK_EQUAL(addresses.size(), 9);
    BOOST_CHECK_THROW(evaluate_nil_legacy_precompile(Precompile::kPointEvaluation, 50000, {}), std::invalid_argument);
    BOOST_CHECK_THROW(evaluate_nil_legacy_precompile(static_cast<Precompile>(0xd5), 50000, {}), std::invalid_argument);
    BOOST_CHECK(!evaluate_precompile(Precompile::kPointEvaluation, 50000, {}).success);
}
