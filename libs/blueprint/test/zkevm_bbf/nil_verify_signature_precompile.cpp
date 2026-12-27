#define BOOST_TEST_MODULE blueprint_nil_verify_signature_precompile

#include <array>
#include <cstdint>
#include <iterator>
#include <string>
#include <vector>

#include <boost/algorithm/hex.hpp>
#include <boost/property_tree/json_parser.hpp>
#include <boost/test/unit_test.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/nil_precompiles.hpp>

namespace {
    std::vector<std::uint8_t> decode(const std::string &hex) {
        std::vector<std::uint8_t> bytes;
        boost::algorithm::unhex(hex, std::back_inserter(bytes));
        return bytes;
    }
}    // namespace

BOOST_AUTO_TEST_CASE(verify_signature_matches_pinned_nil_calls) {
    using namespace nil::blueprint::bbf;
    boost::property_tree::ptree fixture;
    boost::property_tree::read_json(std::string(TEST_DATA_DIR) + "nil_verify_signature_precompile/vectors.json",
                                    fixture);
    BOOST_REQUIRE_EQUAL(fixture.get<std::string>("revision"), "d67cbbe8e86d8703f29f2bdb26e106912ae78c01");
    std::array<std::uint8_t, 20> address {};
    address.back() = 0xfe;

    for (const auto &entry : fixture.get_child("cases")) {
        const auto &v = entry.second;
        BOOST_TEST_CONTEXT(v.get<std::string>("name")) {
            BOOST_REQUIRE_EQUAL(v.get<unsigned>("address"), address.back());
            const auto calldata = decode(v.get<std::string>("input"));
            const auto expected = decode(v.get<std::string>("output"));
            const auto result = evaluate_nil_precompile(address, calldata, v.get<std::uint64_t>("available"));
            BOOST_CHECK_EQUAL(result.gas, v.get<std::uint64_t>("consumed"));
            BOOST_CHECK_EQUAL(result.success, v.get<bool>("success"));
            BOOST_CHECK_EQUAL_COLLECTIONS(result.output.begin(), result.output.end(), expected.begin(), expected.end());
        }
    }
    address[0] = 1;
    BOOST_CHECK_THROW(evaluate_nil_precompile(address, {}, 5000), std::invalid_argument);
}
