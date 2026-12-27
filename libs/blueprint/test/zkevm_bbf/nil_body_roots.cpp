#define BOOST_TEST_MODULE blueprint_zkevm_bbf_nil_body_roots

#include <algorithm>
#include <cstdint>
#include <string>
#include <vector>

#include <boost/algorithm/hex.hpp>
#include <boost/property_tree/json_parser.hpp>
#include <boost/test/unit_test.hpp>

#include <nil/blueprint/zkevm_bbf/types/mpt_policies.hpp>
#include <nil/crypto3/hash/poseidon.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_byte_policy.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/alt_bn128.hpp>
#include <nil/blueprint/bbf/circuit_builder.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/circuits/nil_body_roots.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_block_hash.hpp>
#include "circuit_test_fixture.hpp"

namespace {
    using namespace nil::blueprint::bbf;
    using hash_type = nil::crypto3::hashes::poseidon<nil_byte_policy>;
    using trie_policy = nil::blueprint::bbf::mpt::nil_state_trie_policy<hash_type>;
    using field = hash_type::field_type;
    using shape_type = zkevm_big_field::nil_body_shape;
    using component = zkevm_big_field::nil_body_roots<field, GenerationStage::assignment>;
    using builder_type = circuit_builder<field, zkevm_big_field::nil_body_roots, shape_type>;

    std::vector<std::uint8_t> decode(const std::string &text) {
        std::vector<std::uint8_t> result;
        boost::algorithm::unhex(text, std::back_inserter(result));
        return result;
    }

    template<typename Shape>
    void load_records(const boost::property_tree::ptree &entries, component::records &records,
                      std::vector<Shape> &shapes) {
        for (const auto &item : entries) {
            const auto bytes = decode(item.second.data());
            records.emplace_back(bytes.begin(), bytes.end());
            shapes.push_back(Shape::parse(bytes));
        }
    }
}    // namespace

BOOST_GLOBAL_FIXTURE(zkEVMGlobalFixture);
BOOST_FIXTURE_TEST_SUITE(nil_ssz_body, CircuitTestFixture)

BOOST_AUTO_TEST_CASE(roots_in_node_header) {
    boost::property_tree::ptree fixture;
    boost::property_tree::read_json(std::string(TEST_DATA_DIR) + "nil_roots.json", fixture);
    std::size_t tested = 0;
    for (const auto &item : fixture.get_child("cases")) {
        const auto &block = item.second;
        const auto name = block.get<std::string>("name");
        if (name != "empty" && name != "one" && name != "three" && name != "seventeen") {
            continue;
        }
        ++tested;
        component::input_type input;
        shape_type shape;
        const auto header = decode(block.get<std::string>("block_data"));
        input.block_data.assign(header.begin(), header.end());
        load_records(block.get_child("in_transactions.entries"), input.inbound, shape.inbound);
        load_records(block.get_child("out_transactions.entries"), input.outbound, shape.outbound);
        load_records(block.get_child("receipts.entries"), input.receipts, shape.receipts);

        builder_type builder(shape);
        auto [assignment, roots, desc] = builder.assign(input);
        BOOST_REQUIRE(builder.is_satisfied(assignment, {.thread_pool_size = 1}));
        if (generate_proof && (name == "one" || name == "seventeen")) {
            const auto expected = nil_verified_block_public_inputs<field>(
                header, decode(block.get<std::string>("block_hash")), block.get<std::uint32_t>("shard_id"));
            auto other = expected;
            other[0][144] += 1;
            BOOST_CHECK(
                check_proof<field>(builder.get_circuit(), assignment, desc, {{expected, true}, {other, false}}));
        }
        if (name != "one") {
            continue;
        }
        const auto honest_receipt = decode(block.get_child("receipts.entries").front().second.data());
        auto rejects_rerooted_receipt = [&](const std::vector<std::uint8_t> &receipt) {
            auto altered = input;
            altered.receipts[0].assign(receipt.begin(), receipt.end());
            const auto root = mpt::ordered_trie_root<trie_policy>(std::span(&receipt, 1));
            std::copy(root.begin(), root.end(), altered.block_data.begin() + 144);
            // For a singleton, make the header Bloom agree with the altered receipt as well.
            std::copy_n(receipt.begin() + nil_receipt_shape::bloom_offset, 256, altered.block_data.begin() + 272);
            auto [invalid, ignored, info] = builder.assign(altered);
            BOOST_CHECK(!builder.is_satisfied(invalid, {.thread_pool_size = 1}));
        };
        auto altered = honest_receipt;
        altered[zkevm_big_field::nil_receipt_layout::outbound_count_offset] = 0;
        rejects_rerooted_receipt(altered);
        altered = honest_receipt;
        altered[zkevm_big_field::nil_receipt_layout::txn_hash_offset + 2] ^= 1;
        rejects_rerooted_receipt(altered);
        for (auto fill : {0, 255}) {
            altered = honest_receipt;
            std::fill_n(altered.begin() + nil_receipt_shape::bloom_offset, 256, fill);
            rejects_rerooted_receipt(altered);
        }
        for (auto pos : {72u, 104u, 136u, 144u, 536u}) {
            assignment.public_input(0, pos) += 1;
            BOOST_CHECK(!builder.is_satisfied(assignment, {.thread_pool_size = 1}));
            assignment.public_input(0, pos) -= 1;
        }
        input.inbound.front().back() += 1;
        auto [changed, unused, changed_desc] = builder.assign(input);
        BOOST_CHECK(!builder.is_satisfied(changed, {.thread_pool_size = 1}));
        input.inbound.front().pop_back();
        BOOST_CHECK_THROW(builder.assign(input), std::invalid_argument);
    }
    BOOST_CHECK_EQUAL(tested, 4u);
}

BOOST_AUTO_TEST_SUITE_END()
