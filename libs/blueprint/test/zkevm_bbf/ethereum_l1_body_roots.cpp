#define BOOST_TEST_MODULE blueprint_ethereum_l1_body_roots

#include <boost/property_tree/json_parser.hpp>
#include <boost/test/unit_test.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/babybear.hpp>
#include <nil/crypto3/algebra/fields/babybear/base_field.hpp>
#include <nil/blueprint/bbf/circuit_builder.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/ethereum_l1_json.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/circuits/ethereum_l1_body_roots.hpp>
#include "circuit_test_fixture.hpp"

namespace {
    using namespace nil::blueprint::bbf;
    using namespace zkevm_small_field;
    using field = nil::crypto3::algebra::fields::babybear;
    using proof_field = nil::crypto3::algebra::fields::babybear_fp4;
    using body_component = ethereum_l1_native_keccak<field, GenerationStage::assignment>;
    using builder = circuit_builder<field, ethereum_l1_native_keccak, native_keccak_shape>;
    using tree = boost::property_tree::ptree;

    tree load(const std::string &name) {
        tree data;
        boost::property_tree::read_json(std::string(TEST_DATA_DIR) + name, data);
        return data;
    }

    std::vector<ethereum_rlp::bytes> records(const tree &entries) {
        std::vector<ethereum_rlp::bytes> out;
        for (const auto &item : entries)
            out.push_back(ethereum_hex_bytes(item.second.data()));
        return out;
    }
}    // namespace

BOOST_GLOBAL_FIXTURE(zkEVMGlobalFixture);
BOOST_FIXTURE_TEST_SUITE(ethereum_body, CircuitTestFixture)

BOOST_AUTO_TEST_CASE(ordered_rlp_index_and_node_boundaries) {
    const auto vectors = load("ethereum_l1_body_roots/vectors.json");
    for (const auto &test : vectors.get_child("raw")) {
        std::vector<ethereum_rlp::bytes> values;
        for (const auto &size : test.second.get_child("sizes")) {
            const auto index = values.size();
            auto &record = values.emplace_back(size.second.get_value<std::size_t>());
            for (std::size_t j = 0; j < record.size(); ++j)
                record[j] = static_cast<std::uint8_t>(index + 17 * j);
        }
        const auto expected = ethereum_block_identity(test.second.get<std::string>("root"));
        BOOST_REQUIRE(mpt::ordered_trie_root<mpt::ethereum_state_trie_policy<>>(values) == expected);
        if (values.size() > 1) {
            std::swap(values[0], values[1]);
            BOOST_CHECK(mpt::ordered_trie_root<mpt::ethereum_state_trie_policy<>>(values) != expected);
        }
        if (values.size() == 1) {
            ethereum_body_detail::ordered_trie tries;
            BOOST_REQUIRE(tries.add(values, 0) == expected);
            const auto shape = std::move(tries).finish().shape;
            // These three singleton leaf encodings lie on either side of the Keccak rate.
            BOOST_CHECK_EQUAL(shape.steps.size(), values[0].size() == 128 ? 1 : 2);
        }
    }
}

BOOST_AUTO_TEST_CASE(empty_and_mixed_paris_body_roots) {
    const auto vectors = load("ethereum_l1_body_roots/vectors.json");
    for (const auto &entry : vectors.get_child("bodies")) {
        const auto &test = entry.second;
        const auto header = ethereum_hex_bytes(test.get<std::string>("header"));
        const auto hash = ethereum_block_identity(test.get<std::string>("hash"));
        auto txs = records(test.get_child("transactions"));
        auto receipts = records(test.get_child("receipts"));
        const auto plan = ethereum_paris_body_roots(header, hash, txs, receipts);
        builder b(plan.shape);
        auto instance = plan.public_inputs<field>();
        auto [assignment, component, desc] = b.assign(body_component::input_type {instance[0], {}});
        BOOST_REQUIRE(b.is_satisfied(assignment, {.thread_pool_size = 2}));

        auto altered_header = header;
        altered_header.back() ^= 1;
        BOOST_CHECK_THROW(ethereum_paris_body_roots(altered_header, hash, txs, receipts), std::invalid_argument);
        if (txs.empty()) {
            BOOST_CHECK_EQUAL(plan.shape.steps.size(), 1);    // Both empty roots share one permutation.
            continue;
        }
        // Changing a public intermediate digest also breaks the child's own hash relation.
        const auto child = plan.shape.outputs.front().second;
        BOOST_REQUIRE_GE(child, 64);
        assignment.public_input(0, child) += 1;
        BOOST_CHECK(!b.is_satisfied(assignment, {.thread_pool_size = 2}));
        BOOST_REQUIRE_EQUAL(txs.size(), 3);
        const auto selection = ethereum_paris_body_roots(header, hash, txs, receipts, 2);
        BOOST_REQUIRE(selection.selected_receipt_logs);
        BOOST_REQUIRE_EQUAL(selection.selected_receipt_logs->size(), 1u);
        const auto &log = selection.selected_receipt_logs->front();
        const auto archived = load("ethereum_l1_storage/mainnet.json");
        const auto contract = ethereum_hex_bytes(archived.get<std::string>("recipient"));
        BOOST_CHECK(std::ranges::equal(log.address, contract));
        BOOST_REQUIRE_EQUAL(log.topics.size(), 3u);
        BOOST_CHECK(std::ranges::equal(
            log.topics[0], ethereum_hex_bytes("8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925")));
        BOOST_CHECK(std::ranges::equal(log.data, ethereum_rlp::bytes(32, 255)));
        const auto suffix = receipt_log_fields<field::value_type>(*selection.selected_receipt_logs);
        BOOST_CHECK_EQUAL(suffix.size(), 151u);
        BOOST_CHECK(ethereum_paris_body_roots(header, hash, txs, receipts, 0).selected_receipt_logs->empty());
        BOOST_CHECK_THROW(ethereum_paris_body_roots(header, hash, txs, receipts, 3), std::invalid_argument);
        auto failed_receipts = receipts;
        const auto status = ethereum_body_detail::decode(receipts[2]).fields[0];
        BOOST_REQUIRE_EQUAL(status.size(), 1u);
        failed_receipts[2][status.data() - receipts[2].data()] = 0x80;    // Canonical RLP integer zero.
        BOOST_CHECK_EXCEPTION(ethereum_paris_body_roots(header, hash, txs, failed_receipts, 2), std::invalid_argument,
                              [](const std::invalid_argument &e) {
                                  return std::string(e.what()).find("successful receipt") != std::string::npos;
                              });
        std::swap(txs[0], txs[2]);
        std::swap(receipts[0], receipts[2]);
        BOOST_CHECK_THROW(ethereum_paris_body_roots(header, hash, txs, receipts), std::invalid_argument);
        std::swap(txs[0], txs[2]);
        std::swap(receipts[0], receipts[2]);
        auto different_txs = txs;
        different_txs[0].back() ^= 1;
        BOOST_CHECK_THROW(ethereum_paris_body_roots(header, hash, different_txs, receipts), std::invalid_argument);
        auto different_receipts = receipts;
        different_receipts.pop_back();
        BOOST_CHECK_THROW(ethereum_paris_body_roots(header, hash, txs, different_receipts), std::invalid_argument);
        different_receipts = receipts;
        different_receipts[2].back() ^= 1;
        BOOST_CHECK_THROW(ethereum_paris_body_roots(header, hash, txs, different_receipts), std::invalid_argument);
        auto wrapped = txs;
        wrapped[2] = ethereum_rlp::encode_bytes(txs[2]);
        BOOST_CHECK_THROW(ethereum_paris_body_roots(header, hash, wrapped, receipts), std::invalid_argument);
    }
}

BOOST_AUTO_TEST_CASE(archived_paris_body_proof) {
    const auto block = load("ethereum_l1_transfer/mainnet.json");
    const std::vector<ethereum_rlp::bytes> txs {ethereum_hex_bytes(block.get<std::string>("transaction"))};
    const std::vector<ethereum_rlp::bytes> receipts {ethereum_hex_bytes(block.get<std::string>("receipt"))};
    const auto header = ethereum_hex_bytes(block.get<std::string>("header"));
    const auto hash = ethereum_block_identity("2030f0f12bfc64e7b50e381089b9902f9ccbfebae659dfaf0cbe020f09fd0dc3");
    const auto plan = ethereum_paris_body_roots(header, hash, txs, receipts);
    builder b(plan.shape);
    auto instance = plan.public_inputs<field>();
    auto [assignment, component, desc] = b.assign(body_component::input_type {instance[0], {}});
    BOOST_REQUIRE(b.is_satisfied(assignment, {.thread_pool_size = 2}));
    if (generate_proof) {
        const auto public_data = plan.public_inputs<proof_field>();
        auto wrong = public_data;
        wrong[0][32] += 1;
        auto changed_record = public_data;
        changed_record[0][64] += 1;
        BOOST_REQUIRE(check_proof<proof_field>(b.get_circuit(), assignment, desc,
                                               {{public_data, true}, {wrong, false}, {changed_record, false}}));
    }
}
BOOST_AUTO_TEST_CASE(inconsistent_gas_and_bloom_with_authentic_trie_roots) {
    const auto vectors = load("ethereum_l1_body_roots/vectors.json");
    for (const auto &entry : vectors.get_child("invalid")) {
        const auto &test = entry.second;
        const auto header = ethereum_hex_bytes(test.get<std::string>("header"));
        const auto hash = ethereum_block_identity(test.get<std::string>("hash"));
        const auto txs = records(test.get_child("transactions"));
        const auto receipts = records(test.get_child("receipts"));
        const mpt::digest header_hash = nil::crypto3::hash<ethereum_keccak>(header.begin(), header.end());
        BOOST_REQUIRE(header_hash == hash);
        const auto parsed = ethereum_paris_detail::parse_header(header);
        BOOST_REQUIRE(mpt::ordered_trie_root<mpt::ethereum_state_trie_policy<>>(txs) == parsed.transactions);
        BOOST_REQUIRE(mpt::ordered_trie_root<mpt::ethereum_state_trie_policy<>>(receipts) == parsed.receipts);
        BOOST_CHECK_THROW(ethereum_paris_body_roots(header, hash, txs, receipts), std::invalid_argument);
    }
}
BOOST_AUTO_TEST_CASE(full_paris_block_wire_envelopes) {
    const auto test = load("ethereum_l1_transfer/transfers.json");
    const auto block = ethereum_hex_bytes(test.get<std::string>("block"));
    const auto expected = ethereum_block_identity("a1117916cbd65b5c3e0bb025dde8621a39fe9c0837731177daebc89e28ecb26f");
    const auto body = ethereum_paris_body_envelopes(block);
    BOOST_REQUIRE_EQUAL(body.transactions.size(), 4);
    BOOST_CHECK_EQUAL(body.transactions[2][0], 2);
    BOOST_REQUIRE_NO_THROW(
        ethereum_paris_body_roots(body.header, expected, body.transactions, records(test.get_child("receipts"))));
    // A legacy list wrapped as a byte string is not its Paris block encoding.
    const auto wrapped = ethereum_rlp::encode_list({ethereum_rlp::encode_bytes(body.transactions.front())});
    const auto wrong = ethereum_rlp::encode_list({body.header, wrapped, ethereum_rlp::encode_list({})});
    BOOST_CHECK_THROW(ethereum_paris_body_envelopes(wrong), std::invalid_argument);
}
BOOST_AUTO_TEST_SUITE_END()
