#define BOOST_TEST_MODULE blueprint_zkevm_bbf_nil_ordered_trie

#include <algorithm>
#include <array>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include <boost/algorithm/hex.hpp>
#include <boost/property_tree/json_parser.hpp>
#include <boost/test/unit_test.hpp>

#include <nil/blueprint/zkevm_bbf/types/nil_block_hash.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_child_blocks.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_replay_context.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_ordered_trie.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_receipt_ssz.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_transaction_ssz.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_trie_hash.hpp>

namespace {
    using bytes = std::vector<std::uint8_t>;

    bytes decode(const std::string &text) {
        bytes result;
        boost::algorithm::unhex(text, std::back_inserter(result));
        return result;
    }
}    // namespace

BOOST_AUTO_TEST_CASE(nil_poseidon_byte_and_frame_boundaries) {
    // go-iden3-crypto v0.0.16, poseidon.Sum over bytes[i] = byte(i + 1).
    // Nil returns 32 zero bytes for the empty message.
    const std::pair<std::size_t, const char *> vectors[] = {
        {0, "0000000000000000000000000000000000000000000000000000000000000000"},
        {31, "0c136dddb31ba027c0cceee16ab9b04445c33c83c303ba138ab8b600d60d5a8e"},
        {496, "2af5cdfa889e7700454f155426ff8ff1035767df7b6e4b115dd36411f9816128"},
        {497, "01e39f4ad81dce3da3cac186df4bc070e3928b42bf626421b6cb3970e8aea6a3"},
        {962, "22d9c9bb3599e0423d18ff2ec201f4a1e7c393a86d0a901c71002ccf6554c6bb"}};
    for (const auto &[size, hash] : vectors) {
        bytes message(size);
        for (std::size_t i = 0; i < size; ++i) {
            message[i] = static_cast<std::uint8_t>(i + 1);
        }
        const auto digest = nil::blueprint::bbf::nil_poseidon_hash(message);
        const auto expected = decode(hash);
        BOOST_CHECK_EQUAL_COLLECTIONS(digest.begin(), digest.end(), expected.begin(), expected.end());
    }
}

BOOST_AUTO_TEST_CASE(node_reference_and_index_boundaries) {
    boost::property_tree::ptree fixture;
    boost::property_tree::read_json(std::string(TEST_DATA_DIR) + "nil_roots.json", fixture);
    for (const auto &edge : fixture.get_child("trie_edges")) {
        std::vector<bytes> records;
        for (const auto &entry : edge.second.get_child("entries")) {
            records.push_back(decode(entry.second.data()));
        }
        const auto expected = decode(edge.second.get<std::string>("root"));
        const auto root = nil::blueprint::bbf::nil_ordered_trie_root(records);
        BOOST_CHECK_EQUAL_COLLECTIONS(root.begin(), root.end(), expected.begin(), expected.end());
    }
}

BOOST_AUTO_TEST_CASE(child_block_roots_match_nil_proposals) {
    using namespace nil::blueprint::bbf;
    using digest = std::array<std::uint8_t, 32>;
    using layout = nil_block_data_roots<std::uint8_t>;
    for (const auto filename : {"empty_block.json", "forward_only_block.json"}) {
        boost::property_tree::ptree fixture;
        boost::property_tree::read_json(std::string(TEST_DATA_DIR) + "nil_execution_block/" + filename, fixture);
        const auto header = decode(fixture.get<std::string>("header"));
        BOOST_REQUIRE_EQUAL(header.size(), layout::encoded_size);
        const auto expected = std::span(header).subspan(layout::receipts_offset + 32, 32);
        std::vector<digest> children;
        for (const auto &row : fixture.get_child("shard_hashes")) {
            const auto bytes = decode(row.second.data());
            BOOST_REQUIRE_EQUAL(bytes.size(), 32);
            std::copy(bytes.begin(), bytes.end(), children.emplace_back().begin());
        }
        BOOST_CHECK(std::ranges::equal(nil_child_blocks_root(children), expected));
        if (children.size() > 1) {
            std::swap(children.front(), children.back());
            BOOST_CHECK(!std::ranges::equal(nil_child_blocks_root(children), expected));
        }
    }

    // d67cbbe mpt.SetBatch: ShardId(i).Bytes() -> Hash(big-endian i).MarshalSSZ(), i=1..257.
    std::vector<digest> children(257);
    for (std::size_t i = 0; i < children.size(); ++i) {
        children[i][30] = static_cast<std::uint8_t>((i + 1) >> 8);
        children[i][31] = static_cast<std::uint8_t>(i + 1);
    }
    BOOST_CHECK(std::ranges::equal(nil_child_blocks_root(children),
                                   decode("19fb444162982f6fd1bc66d64032fda770ed4d74fcaca62d1eaceb728c52c9f4")));
    children.resize(65536);
    BOOST_CHECK_THROW(nil_child_blocks_root(children), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(remote_tracer_execution_context_from_headers) {
    using namespace nil::blueprint::bbf;
    boost::property_tree::ptree fixture;
    boost::property_tree::read_json(std::string(TEST_DATA_DIR) + "nil_state_proofs.json", fixture);
    for (const auto &item : fixture.get_child("replacements")) {
        const auto &test = item.second;
        if (test.get<std::string>("name") != "singleton") {
            continue;
        }
        const auto previous = decode(test.get<std::string>("before.block_data"));
        const auto previous_hash = decode(test.get<std::string>("before.block_hash"));
        const auto current = decode(test.get<std::string>("after.block_data"));
        const auto current_hash = decode(test.get<std::string>("after.block_hash"));
        const auto shard = test.get<std::uint32_t>("shard_id");
        const auto context = nil_verified_replay_block_context(previous, previous_hash, current, current_hash, shard);
        BOOST_CHECK_EQUAL(context.number, 41u);
        BOOST_CHECK_EQUAL(context.timestamp, 1700000123u);
        auto different = current;
        different[nil_block_data_roots<std::uint8_t>::timestamp_offset] ^= 1;
        BOOST_CHECK_THROW(nil_verified_replay_block_context(previous, previous_hash, different, current_hash, shard),
                          std::invalid_argument);
        return;
    }
    BOOST_FAIL("Missing linked Nil block headers");
}

BOOST_AUTO_TEST_CASE(roots_from_nil_go_node) {
    boost::property_tree::ptree fixture;
    boost::property_tree::read_json(std::string(TEST_DATA_DIR) + "nil_roots.json", fixture);
    BOOST_REQUIRE_EQUAL(fixture.get<std::string>("revision"), "d67cbbe8e86d8703f29f2bdb26e106912ae78c01");
    for (const auto &[key, block] : fixture.get_child("cases")) {
        for (const auto *name : {"in_transactions", "out_transactions", "receipts"}) {
            BOOST_TEST_CONTEXT(block.get<std::string>("name") << " " << name) {
                const auto &trie = block.get_child(name);
                std::vector<bytes> records;
                for (const auto &entry : trie.get_child("entries")) {
                    records.emplace_back(decode(entry.second.data()));
                }
                const auto expected = decode(trie.get<std::string>("root"));
                const auto root = nil::blueprint::bbf::nil_ordered_trie_root(records);
                BOOST_CHECK_EQUAL_COLLECTIONS(root.begin(), root.end(), expected.begin(), expected.end());
                if (records.size() == 3) {
                    std::swap(records.front(), records.back());
                    BOOST_CHECK(nil::blueprint::bbf::nil_ordered_trie_root(records) != root);
                    records.pop_back();
                    BOOST_CHECK(nil::blueprint::bbf::nil_ordered_trie_root(records) != root);
                }
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(block_identity_binds_verifier_public_inputs) {
    using namespace nil::blueprint::bbf;
    using field = nil_poseidon::field_type;
    boost::property_tree::ptree fixture;
    boost::property_tree::read_json(std::string(TEST_DATA_DIR) + "nil_roots.json", fixture);
    for (const auto &[key, block] : fixture.get_child("cases")) {
        const auto header = decode(block.get<std::string>("block_data"));
        const auto hash = decode(block.get<std::string>("block_hash"));
        const auto shard = block.get<std::uint32_t>("shard_id");
        const auto inputs = nil_verified_block_public_inputs<field>(header, hash, shard);
        BOOST_REQUIRE_EQUAL(inputs.size(), 1u);
        BOOST_REQUIRE_EQUAL(inputs[0].size(), 572u);
        BOOST_CHECK(std::equal(inputs[0].begin(), inputs[0].end(), header.begin()));
        BOOST_CHECK_THROW(nil_verified_block_public_inputs<field>(header, hash, shard ^ 1), std::invalid_argument);

        auto modified = header;
        modified.back() ^= 1;
        BOOST_CHECK_THROW(nil_verified_block_public_inputs<field>(modified, hash, shard), std::invalid_argument);
        BOOST_CHECK_THROW(nil_verified_block_public_inputs<field>(header, hash, shard + 65536), std::invalid_argument);
        BOOST_CHECK_THROW(nil_verified_block_public_inputs<field>(header, std::span(hash).first(31), shard),
                          std::invalid_argument);

        // Even a matching digest cannot authorize noncanonical SSZ input.
        auto reject_noncanonical = [&](const bytes &bad_header) {
            auto bad_hash = nil_poseidon_hash(bad_header);
            std::copy_n(hash.begin(), 2, bad_hash.begin());
            BOOST_CHECK_THROW(nil_verified_block_public_inputs<field>(bad_header, bad_hash, shard),
                              std::invalid_argument);
        };
        modified = header;
        modified[536] ^= 1;
        reject_noncanonical(modified);
        modified = header;
        modified.pop_back();
        reject_noncanonical(modified);
    }
}

BOOST_AUTO_TEST_CASE(transaction_hashes_from_nil_go_node) {
    using nil::blueprint::bbf::nil_transaction_shape;
    boost::property_tree::ptree fixture;
    boost::property_tree::read_json(std::string(TEST_DATA_DIR) + "nil_roots.json", fixture);
    auto sharded_hash = [](const bytes &record) {
        const auto shape = nil_transaction_shape::parse(record);
        auto digest = nil::blueprint::bbf::nil_poseidon_hash(shape.hash_preimage<std::uint8_t>(record));
        std::copy_n(record.begin() + nil_transaction_shape::to_offset, 2, digest.begin());
        return digest;
    };
    bool checked_one = false;
    for (const auto &[key, block] : fixture.get_child("cases")) {
        if (block.get<std::string>("name") != "one") {
            continue;
        }
        checked_one = true;
        auto external = decode(block.get_child("in_transactions.entries").front().second.data());
        const auto receipt = decode(block.get_child("receipts.entries").front().second.data());
        const auto hash = sharded_hash(external);
        BOOST_REQUIRE_GE(receipt.size(), 325);
        BOOST_CHECK_EQUAL_COLLECTIONS(hash.begin(), hash.end(), receipt.begin() + 293, receipt.begin() + 325);

        // All remaining expected values are Transaction.Hash() at Nil d67cbbe.
        // Vary the external flags on the same record; toExternal chooses deploy before refund.
        for (const auto &[flags, expected_hex] : std::initializer_list<std::pair<std::uint8_t, const char *>> {
                 {2, "00016e267e252d7d3bc3d07797706c2b4d8e4e9da1fa531a6e82bc01f915c399"},
                 {4, "0001c23e957dafb62ffacb9f5a2d5c70ea0922ea312dc21a10c7fb476af3f713"},
                 {6, "00016e267e252d7d3bc3d07797706c2b4d8e4e9da1fa531a6e82bc01f915c399"}}) {
            external[0] = flags;
            const auto actual = sharded_hash(external);
            const auto expected = decode(expected_hex);
            BOOST_CHECK_EQUAL_COLLECTIONS(actual.begin(), actual.end(), expected.begin(), expected.end());
        }
        const auto internal = decode(block.get_child("out_transactions.entries").front().second.data());
        const auto shape = nil_transaction_shape::parse(internal);
        BOOST_REQUIRE(shape.is_internal());
        BOOST_CHECK(shape.hash_preimage<std::uint8_t>(internal) == internal);
        const auto actual = sharded_hash(internal);
        const auto expected = decode("0002421d78b18bee90f1cd71f53e99000b7399bea532c7b64b6bf137ae348978");
        BOOST_CHECK_EQUAL_COLLECTIONS(actual.begin(), actual.end(), expected.begin(), expected.end());
    }
    BOOST_CHECK(checked_one);
}

BOOST_AUTO_TEST_CASE(transaction_ssz_checks_list_bounds_and_offsets) {
    using nil::blueprint::bbf::nil_transaction_shape;
    nil_transaction_shape shape {0, 3, 1, 1, 2};
    bytes record(shape.size());
    shape.for_fixed_bytes([&](std::size_t pos, std::uint8_t byte) { record[pos] = byte; });
    const auto parsed = nil_transaction_shape::parse(record);
    BOOST_CHECK_EQUAL(parsed.data_size, 3u);
    BOOST_CHECK_EQUAL(parsed.token_count, 1u);
    BOOST_CHECK_EQUAL(parsed.request_count, 1u);
    BOOST_CHECK_EQUAL(parsed.signature_size, 2u);
    BOOST_CHECK_EQUAL(parsed.hash_size(), 82u);
    record[177] += 1;
    BOOST_CHECK_THROW(nil_transaction_shape::parse(record), std::invalid_argument);
    shape.request_count = 4097;
    BOOST_CHECK_THROW(shape.size(), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(receipt_logs_reproduce_nil_node_blooms) {
    using nil::blueprint::bbf::nil_receipt_shape;
    boost::property_tree::ptree fixture;
    boost::property_tree::read_json(std::string(TEST_DATA_DIR) + "nil_roots.json", fixture);
    for (const auto &[name, block] : fixture.get_child("cases")) {
        std::array<std::uint8_t, 256> block_bloom {};
        for (const auto &[key, entry] : block.get_child("receipts.entries")) {
            const auto record = decode(entry.data());
            const auto shape = nil_receipt_shape::parse(record);
            BOOST_REQUIRE_EQUAL(shape.size(), record.size());
            std::array<std::uint8_t, 256> bloom {};
            shape.bloom_preimages<std::uint8_t>(record, [&](auto bytes) {
                const auto digest = nil::blueprint::bbf::nil_poseidon_hash(bytes);
                for (std::size_t i = 0; i < 6; i += 2) {
                    const auto bit = ((digest[i] << 8) | digest[i + 1]) & 2047;
                    bloom[255 - bit / 8] |= 1u << (bit % 8);
                }
            });
            BOOST_CHECK_EQUAL_COLLECTIONS(bloom.begin(), bloom.end(), record.begin() + 17, record.begin() + 273);
            for (std::size_t i = 0; i < bloom.size(); ++i) {
                block_bloom[i] |= bloom[i];
            }
        }
        const auto header = decode(block.get<std::string>("block_data"));
        BOOST_REQUIRE_GE(header.size(), 528);
        BOOST_CHECK_EQUAL_COLLECTIONS(
            block_bloom.begin(), block_bloom.end(), header.begin() + 272, header.begin() + 528);
    }
}

BOOST_AUTO_TEST_CASE(receipt_debug_log_offsets_and_bloom_exclusion) {
    using nil::blueprint::bbf::nil_receipt_shape;
    // At d67cbbe, marshal a receipt containing DebugLog{Message: "ok", Data: [42, 42]}.
    // The following bytes are its entire DebugLogs list.
    const auto debug = decode(
        "04000000080000000a0000006f6b0800000028000000"
        "2a00000000000000000000000000000000000000000000000000000000000000"
        "2a00000000000000000000000000000000000000000000000000000000000000");
    bytes record(377);
    record[13] = 0x59;
    record[14] = 1;
    record[273] = record[277] = 0x79;
    record[274] = record[278] = 1;
    record.insert(record.end(), debug.begin(), debug.end());
    const auto shape = nil_receipt_shape::parse(record);
    BOOST_REQUIRE_EQUAL(shape.debug_logs.size(), 1u);
    BOOST_CHECK_EQUAL(shape.debug_logs[0].data_count, 2u);
    shape.for_fixed_bytes([&](std::size_t pos, auto expected) { BOOST_CHECK_EQUAL(record.at(pos), expected); });
    std::size_t preimages = 0;
    shape.bloom_preimages<std::uint8_t>(record, [&](auto) { ++preimages; });
    BOOST_CHECK_EQUAL(preimages, 0u);
    record[0] = 2;
    BOOST_CHECK_THROW(nil_receipt_shape::parse(record), std::invalid_argument);
    record[0] = 0;
    ++record[377 + 18];    // Second uint256 starts one byte late.
    BOOST_CHECK_THROW(nil_receipt_shape::parse(record), std::invalid_argument);
}
