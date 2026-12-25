#define BOOST_TEST_MODULE blueprint_ethereum_l1_headers

#include <numeric>
#include <string>

#include <boost/algorithm/hex.hpp>
#include <boost/property_tree/json_parser.hpp>
#include <boost/test/unit_test.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/ethereum_l1_transfer.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/ethereum_paris_block_history.hpp>

#include <nil/blueprint/zkevm_bbf/loaders/ethereum_paris_curve_precompiles.hpp>

namespace {
    using namespace nil::blueprint::bbf;
    using namespace ethereum_rlp;

    bytes hex(const std::string &text) {
        bytes out;
        boost::algorithm::unhex(text, std::back_inserter(out));
        return out;
    }

    digest fixture_hash(view encoded) {
        return nil::crypto3::hash<ethereum_keccak>(encoded.begin(), encoded.end());
    }

    digest hash_from(const bytes &b) {
        if (b.size() != 32)
            throw std::invalid_argument("Expected fixture digest");
        digest out;
        std::copy(b.begin(), b.end(), out.begin());
        return out;
    }

    bytes replace_field(view encoded, std::size_t n, bytes replacement) {
        const auto fields = split_list(encoded);
        std::vector<bytes> out;
        for (auto item : fields)
            out.emplace_back(item.begin(), item.end());
        out.at(n) = std::move(replacement);
        return encode_list(out);
    }
}    // namespace

BOOST_AUTO_TEST_CASE(typed_signature_vectors) {
    // Produced by Geth v1.14.12 crypto.Sign, rlp.EncodeToBytes, private key 1.
    const std::string access =
        "01f8610101148275309400112233445566778899001122334455667788992c80c080a06e4946ec1ad9204c7aca891c240d2ad857ece166"
        "52a1cf36b7fe7809858fdfd7a03f84fc59ae7bd4c13affb163655f52f5043e761e5b1d148dfa7f3100d367b9c4";
    const std::string dynamic =
        "02f862010103148275309400112233445566778899001122334455667788992c80c080a0836066d1b3f4be051c668c183320e81e4349e9"
        "bb321e7632992d6786add34388a01c0c8f92903cb0d7b2001348f7be1c95dde8cd5ef66f6594f6ae6cd57cc0ecf9";
    for (const auto &encoded : {access, dynamic}) {
        auto tx = hex(encoded);
        ethereum_paris_transfer transfer {};
        transfer.base_fee = 10;
        ethereum_paris_detail::authenticate_transfer(tx, 1, tx.front(), transfer);
        BOOST_CHECK(std::ranges::equal(transfer.sender, hex("7e5f4552091a69125d5dfcb7b8c2659029395bdf")));
        BOOST_CHECK_EQUAL(transfer.max_fee_per_gas, 20);
        BOOST_CHECK_EQUAL(transfer.effective_gas_price, tx.front() == 1 ? 20 : 13);
        BOOST_CHECK_EQUAL(transfer.gas_limit, 30000u);
        BOOST_CHECK_THROW(ethereum_paris_detail::authenticate_transfer(tx, 2, tx.front(), transfer),
                          std::invalid_argument);
        auto replace = [&](std::size_t index, bytes field) {
            return ethereum_paris_detail::typed_payload(tx.front(), replace_field(view(tx).subspan(1), index, field));
        };
        const auto count = split_list(view(tx).subspan(1)).size();
        for (const auto &bad :
             {replace(count - 1, encode_uint(0)), replace(count - 1, encode_uint(integer(1) << 255)),
              replace(count - 3, encode_uint(2)), replace(count - 4, encode_list({encode_bytes({})})),
              replace(count - 6, encode_bytes(bytes {0x00, 0x02})), replace(count - 7, encode_bytes(bytes(1, 0)))}) {
            BOOST_CHECK_THROW(ethereum_paris_detail::authenticate_transfer(bad, 1, bad.front(), transfer),
                              std::invalid_argument);
        }
    }
}

BOOST_AUTO_TEST_CASE(canonical_wire_encodings) {
    BOOST_CHECK_THROW(exact(bytes {}), std::invalid_argument);
    BOOST_CHECK_THROW(string_value(bytes {0x81, 0x01}), std::invalid_argument);
    BOOST_CHECK_THROW(uint_value(bytes {0}), std::invalid_argument);
    BOOST_CHECK_THROW(split_list(bytes {0xc2, 0x80}), std::invalid_argument);
    BOOST_CHECK_THROW(split_list(bytes {0xf8, 0x01, 0x80}), std::invalid_argument);
    BOOST_CHECK_THROW(split_list(bytes {0xc0, 0x80}), std::invalid_argument);
    BOOST_CHECK_THROW(string_value(bytes {0xb9, 0, 0x80}), std::invalid_argument);
    BOOST_CHECK_THROW(string_value(bytes {0xbf, 255, 255, 255, 255, 255, 255, 255, 255}), std::invalid_argument);
    for (std::size_t size : {0, 1, 55, 56, 255, 256, 511}) {
        bytes original(size, 0x80);
        const auto encoded = encode_bytes(original);
        BOOST_CHECK(std::ranges::equal(string_value(encoded), original));
    }
}

BOOST_AUTO_TEST_CASE(london_base_fee_transition) {
    ethereum_paris_detail::header parent {};
    parent.gas_limit = 30000001;    // The target uses integer division by two.
    parent.base_fee = 1000000000;
    for (auto [used, expected] : {std::pair {0u, 875000000u},
                                  {14999999u, 999999992u},
                                  {15000000u, 1000000000u},
                                  {15000001u, 1000000008u},
                                  {30000000u, 1125000000u}}) {
        parent.gas_used = used;
        BOOST_CHECK_EQUAL(ethereum_paris_detail::child_base_fee(parent), expected);
    }
    parent.base_fee = 1;
    parent.gas_used = 15000001;
    BOOST_CHECK_EQUAL(ethereum_paris_detail::child_base_fee(parent), 2u);
    parent.gas_used = 14999999;
    BOOST_CHECK_EQUAL(ethereum_paris_detail::child_base_fee(parent), 1u);
}

BOOST_AUTO_TEST_CASE(paris_receipt_log_order_and_bloom) {
    using namespace ethereum_paris_detail;
    ethereum_address contract {};
    std::iota(contract.begin(), contract.end(), std::uint8_t {0});
    std::vector<ethereum_receipt_log> logs {{contract, {}, {0x11, 0x22}}, {contract, {}, {0x00, 0x80, 0xff}}};
    for (std::uint8_t i = 0; i < 4; ++i)
        logs.back().topics.emplace_back().fill(i);

    // Independent Python rlp, eth_bloom and eth_hash vectors for a LOG0 followed by a LOG4.
    const std::array expected {"5885702e886c8d89bdd8c9bb6a4cc37e341d2dffc7c21fcfb418ed777ac25c50",
                               "53011f6da6d056a5d2934a162e7db50a392a97a5d538aa81ca7860e9ef9e6037",
                               "b1de3e8dd3fad9df2aad074f5d464f4f05ff13455dd1ed4db10249db05b3336e"};
    for (unsigned type = 0; type < expected.size(); ++type) {
        std::array<std::uint8_t, 256> block_bloom {};
        block_bloom[0] = 0x80;    // A bit set by a previous transaction.
        const auto receipt = paris_receipt(type, 54321, true, logs, block_bloom);
        BOOST_CHECK(fixture_hash(receipt) == hash_from(hex(expected[type])));
        const auto fields = split_list(view(receipt).subspan(type ? 1 : 0));
        auto combined = fixed_string<256>(fields.at(2));
        combined[0] |= 0x80;
        BOOST_CHECK(block_bloom == combined);
    }

    std::array<std::uint8_t, 256> block_bloom {};
    block_bloom[17] = 0x04;
    const auto previous = block_bloom;
    const auto reverted = paris_receipt(1, 60000, false, logs, block_bloom);
    BOOST_CHECK(fixture_hash(reverted) ==
                hash_from(hex("df4e902ac22a0ea5c8b54d4bc6580a5c2844a6479891fe39b270f84d31f88d83")));
    BOOST_CHECK(block_bloom == previous);
    logs.back().topics.emplace_back();
    BOOST_CHECK_THROW(paris_receipt(1, 60000, true, logs, block_bloom), std::invalid_argument);
    BOOST_CHECK(block_bloom == previous);
}

BOOST_AUTO_TEST_CASE(paris_approval_receipt_matches_mainnet) {
    using namespace ethereum_paris_detail;
    boost::property_tree::ptree fixture;
    boost::property_tree::read_json(std::string(TEST_DATA_DIR) + "ethereum_l1_storage/mainnet.json", fixture);
    auto field = [&](const char *key) { return hex(fixture.get<std::string>(key)); };
    auto child = parse_header(field("header"));
    ethereum_paris_transfer tx {};
    tx.base_fee = child.base_fee;
    const auto raw = field("transaction");
    const auto type = transaction_type(raw);
    authenticate_transfer(raw, 1, type, tx, ethereum_paris_profile::erc20_approve);
    BOOST_CHECK(approval_receipt(tx, type, child) == field("receipt"));
    child.bloom[0] ^= 1;
    BOOST_CHECK_THROW(approval_receipt(tx, type, child), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(fixture_header_link_signed_transaction_and_receipt) {
    boost::property_tree::ptree fixture;
    boost::property_tree::read_json(std::string(TEST_DATA_DIR) + "ethereum_l1_transfer/block.json", fixture);
    auto field = [&](const char *key) { return hex(fixture.get<std::string>(key)); };
    const auto parent = field("parent_header"), block = field("header");
    const auto parent_hash = hash_from(field("parent_hash")), block_hash = hash_from(field("block_hash"));
    const auto tx = field("transaction"), receipt = field("receipt");
    const auto chain = fixture.get<std::uint64_t>("chain_id");
    const auto checked = validate_ethereum_paris_transfer(parent, block, tx, receipt, parent_hash, block_hash, chain);
    BOOST_CHECK(checked.parent_state_root == hash_from(field("parent_state_root")));
    BOOST_CHECK(checked.state_root == hash_from(field("state_root")));
    BOOST_CHECK(std::ranges::equal(checked.sender, field("sender")));
    BOOST_CHECK(std::ranges::equal(checked.recipient, field("recipient")));
    BOOST_CHECK(std::ranges::equal(checked.beneficiary, field("beneficiary")));
    BOOST_CHECK_THROW(validate_ethereum_paris_transfer(parent, block, tx, receipt, block_hash, parent_hash, chain),
                      std::invalid_argument);
    BOOST_CHECK_THROW(validate_ethereum_paris_transfer(parent, block, tx, receipt, parent_hash, block_hash, chain + 1),
                      std::invalid_argument);

    const auto fields = split_list(block);
    for (const auto &changed :
         {replace_field(block, 0, encode_bytes(bytes(32, 0))), replace_field(block, 1, encode_bytes(bytes(32, 0))),
          replace_field(block, 4, encode_bytes(bytes(32, 1))), replace_field(block, 5, encode_bytes(bytes(32, 1))),
          replace_field(block, 6, encode_bytes(bytes(256, 1))), replace_field(block, 7, encode_uint(1)),
          replace_field(block, 8, encode_uint(uint_value(fields[8]) + 1)), replace_field(block, 9, encode_uint(5000)),
          replace_field(block, 10, encode_uint(42000)), replace_field(block, 11, encode_uint(1)),
          replace_field(block, 11, encode_uint(1681338455)), replace_field(block, 12, encode_bytes(bytes(33, 1))),
          replace_field(block, 14, encode_bytes(bytes(8, 1))),
          replace_field(block, 15, encode_uint(uint_value(fields[15]) + 1))}) {
        BOOST_CHECK_THROW(
            validate_ethereum_paris_transfer(parent, changed, tx, receipt, parent_hash, fixture_hash(changed), chain),
            std::invalid_argument);
    }
    const auto bad_receipt = replace_field(receipt, 0, encode_uint(0));
    const auto failed = replace_field(block, 5, encode_bytes(ethereum_paris_detail::singleton_trie_root(bad_receipt)));
    BOOST_CHECK_THROW(
        validate_ethereum_paris_transfer(parent, failed, tx, bad_receipt, parent_hash, fixture_hash(failed), chain),
        std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(ethereum_mainnet_block_16899880) {
    boost::property_tree::ptree fixture;
    boost::property_tree::read_json(std::string(TEST_DATA_DIR) + "ethereum_l1_transfer/mainnet.json", fixture);
    auto field = [&](const char *key) { return hex(fixture.get<std::string>(key)); };
    // Execution block 16,899,880 on the canonical Ethereum chain, 2023-03-24.
    const auto expected = hash_from(hex("2030f0f12bfc64e7b50e381089b9902f9ccbfebae659dfaf0cbe020f09fd0dc3"));
    const auto checked =
        validate_ethereum_paris_transfer(field("parent_header"), field("header"), field("transaction"),
                                         field("receipt"), hash_from(field("parent_hash")), expected, 1);
    BOOST_CHECK(checked.state_root == hash_from(field("state_root")));
    BOOST_CHECK(checked.parent_state_root == hash_from(field("parent_state_root")));
    BOOST_CHECK(std::ranges::equal(checked.sender, field("sender")));
    BOOST_CHECK(std::ranges::equal(checked.recipient, field("recipient")));
    BOOST_CHECK(std::ranges::equal(checked.beneficiary, hex("9dfd5b34f66f2121725953e92c2b5d192931cf6d")));
    BOOST_CHECK_EQUAL(checked.gas_limit, 60000u);
    BOOST_CHECK_EQUAL(checked.base_fee, 24615953854uLL);
    BOOST_CHECK_EQUAL(checked.value, 5040000000000000uLL);
}

BOOST_AUTO_TEST_CASE(authenticated_paris_blockhash_window) {
    using nil::blueprint::zkevm_word_from_bytes;
    using nil::blueprint::zkevm_word_type;
    boost::property_tree::ptree fixture;
    boost::property_tree::read_json(std::string(TEST_DATA_DIR) + "ethereum_l1_transfer/mainnet.json", fixture);
    const auto current = hex(fixture.get<std::string>("header"));
    const auto parent = hex(fixture.get<std::string>("parent_header"));
    const auto anchor = hash_from(hex(fixture.get<std::string>("block_hash")));
    const ethereum_paris_block_history history(current, anchor, {parent});
    const auto height = history.number();
    BOOST_REQUIRE_EQUAL(height, 16899880);
    BOOST_CHECK(history.query(height - 1) == zkevm_word_from_bytes(hex(fixture.get<std::string>("parent_hash"))));
    BOOST_CHECK(history.query(height - 2) ==
                zkevm_word_from_bytes(hex("28ce90272c2b9eecaa00a506dc72b648e463568f3814daaa83267ebba917945c")));
    BOOST_CHECK_THROW(history.query(height - 3), std::invalid_argument);
    BOOST_CHECK(history.query(height) == 0);
    BOOST_CHECK(history.query(zkevm_word_type(height - 1) + (zkevm_word_type(1) << 192)) == 0);
    BOOST_CHECK(history.query(height - 257) == 0);
    BOOST_CHECK_THROW((ethereum_paris_block_history(current, anchor, {current})), std::invalid_argument);
    BOOST_CHECK_THROW((ethereum_paris_block_history(current, fixture_hash(parent))), std::invalid_argument);

    // At the Merge boundary, the execution checkpoint can authenticate PoW
    // ancestor headers, whose difficulty and nonce differ from Paris.
    constexpr auto first_paris = 15537394;
    std::vector<bytes> ancestors;
    digest previous {};
    for (unsigned i = 0; i < 256; ++i) {
        auto header = replace_field(parent, 0, encode_bytes(previous));
        header = replace_field(header, 7, encode_uint(100));
        header = replace_field(header, 8, encode_uint(first_paris - 256 + i));
        previous = fixture_hash(header);
        ancestors.push_back(std::move(header));
    }
    const auto oldest = fixture_hash(ancestors.front());
    std::reverse(ancestors.begin(), ancestors.end());
    auto child = replace_field(current, 0, encode_bytes(previous));
    child = replace_field(child, 8, encode_uint(first_paris));
    const ethereum_paris_block_history merged(child, fixture_hash(child), ancestors);
    const auto table = merged.records({first_paris - 256, first_paris - 257, first_paris});
    BOOST_CHECK(table[0].second == zkevm_word_from_bytes(bytes(oldest.begin(), oldest.end())));
    BOOST_CHECK(table[1].second == 0 && table[2].second == 0);
    ancestors.front() = replace_field(ancestors.front(), 8, encode_uint(first_paris - 2));
    child = replace_field(child, 0, encode_bytes(fixture_hash(ancestors.front())));
    BOOST_CHECK_THROW((ethereum_paris_block_history(child, fixture_hash(child), ancestors)), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(first_mainnet_paris_header_links_to_the_terminal_pow_anchor) {
    using namespace ethereum_paris_detail;
    boost::property_tree::ptree fixture;
    boost::property_tree::read_json(std::string(TEST_DATA_DIR) + "ethereum_l1_transfer/merge_headers.json", fixture);
    auto parent = hex(fixture.get<std::string>("parent_header"));
    auto child = hex(fixture.get<std::string>("header"));
    const auto parent_hash = hash_from(hex(fixture.get<std::string>("parent_hash")));
    const auto child_hash = hash_from(hex(fixture.get<std::string>("block_hash")));
    const auto [pow, pos] = validate_headers(parent, child, parent_hash, child_hash, 1);
    BOOST_CHECK_EQUAL(pow.number, 15537393);
    BOOST_CHECK_EQUAL(pos.number, 15537394);
    BOOST_CHECK_THROW(parse_header(parent), std::invalid_argument);
    const ethereum_paris_block_history history(child, child_hash, {parent});
    BOOST_CHECK(history.query(pos.number - 1) ==
                nil::blueprint::zkevm_word_from_bytes(bytes(parent_hash.begin(), parent_hash.end())));
    parent = replace_field(parent, 12, encode_bytes(bytes {0x42}));
    child = replace_field(child, 0, encode_bytes(fixture_hash(parent)));
    BOOST_CHECK_THROW(validate_headers(parent, child, fixture_hash(parent), fixture_hash(child), 1),
                      std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(paris_bn254_precompiles_match_reference_client) {
    boost::property_tree::ptree fixture;
    boost::property_tree::read_json(std::string(TEST_DATA_DIR) + "ethereum_l1_transfer/curve_precompiles.json",
                                    fixture);
    for (const auto &[_, item] : fixture.get_child("cases")) {
        BOOST_TEST_CONTEXT(item.get<std::string>("name")) {
            const auto checked = ethereum_paris_detail::paris_curve_precompile(item.get<unsigned>("address"),
                                                                               hex(item.get<std::string>("data")),
                                                                               item.get<std::uint64_t>("available"));
            BOOST_CHECK_EQUAL(checked.gas, item.get<std::uint64_t>("gas"));
            BOOST_CHECK_EQUAL(checked.success, item.get<bool>("success"));
            BOOST_CHECK(checked.output == hex(item.get<std::string>("output")));
        }
    }
    BOOST_CHECK_THROW(ethereum_paris_detail::paris_curve_precompile(10, {}, 50000), std::invalid_argument);
}
