#pragma once

#include <algorithm>
#include <cstdint>
#include <limits>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

#include <nil/crypto3/hash/algorithm/hash.hpp>
#include <nil/crypto3/hash/poseidon.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_byte_policy.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_block_data.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_storage_change.hpp>

namespace nil::blueprint::bbf {
    // The verifier supplies the expected identity from its authenticated block source.
    // Nil d67cbbe, Block.Hash(shardId) hashes canonical BlockData SSZ and replaces
    // the first two digest bytes with the big-endian shard ID.
    inline nil_block_data_roots<std::uint8_t> nil_verified_block_roots(std::span<const std::uint8_t> header,
                                                                       std::span<const std::uint8_t>
                                                                           expected_hash,
                                                                       std::uint32_t shard_id) {
        using block_data = nil_block_data_roots<std::uint8_t>;
        if (expected_hash.size() != block_data::hash_size || shard_id > std::numeric_limits<std::uint16_t>::max()) {
            throw std::invalid_argument("Nil block identity requires a 32-byte hash and 16-bit shard ID");
        }
        auto roots = block_data::read(header);
        using hash_type = crypto3::hashes::poseidon<nil_byte_policy>;
        hash_type::digest_type digest = crypto3::hash<hash_type>(header.begin(), header.end());
        digest[0] = static_cast<std::uint8_t>(shard_id >> 8);
        digest[1] = static_cast<std::uint8_t>(shard_id);
        if (!std::equal(digest.begin(), digest.end(), expected_hash.begin())) {
            throw std::invalid_argument("Nil BlockData does not match the expected block hash and shard");
        }
        return roots;
    }

    template<typename Field>
    std::vector<std::vector<typename Field::value_type>>
        nil_verified_block_public_inputs(std::span<const std::uint8_t> header,
                                         std::span<const std::uint8_t> expected_hash, std::uint32_t shard_id) {
        nil_verified_block_roots(header, expected_hash, shard_id);
        return {std::vector<typename Field::value_type>(header.begin(), header.end())};
    }

    struct nil_verified_blocks {
        nil_block_data_roots<std::uint8_t> before, after;
        std::uint64_t previous_height, current_timestamp;
    };

    inline nil_verified_blocks nil_verified_header_pair(std::span<const std::uint8_t> pre_header,
                                                        std::span<const std::uint8_t>
                                                            expected_pre_hash,
                                                        std::span<const std::uint8_t>
                                                            post_header,
                                                        std::span<const std::uint8_t>
                                                            expected_post_hash,
                                                        std::uint32_t shard) {
        const auto pre = nil_verified_block_roots(pre_header, expected_pre_hash, shard);
        const auto post = nil_verified_block_roots(post_header, expected_post_hash, shard);
        auto read_u64 = [](std::span<const std::uint8_t> header, std::size_t offset) {
            std::uint64_t value = 0;
            for (std::size_t i = 0; i < 8; ++i) {
                value |= std::uint64_t(header[offset + i]) << (8 * i);
            }
            return value;
        };
        using layout = nil_block_data_roots<std::uint8_t>;
        const auto previous_height = read_u64(pre_header, 0);
        if (previous_height == std::numeric_limits<std::uint64_t>::max() ||
            read_u64(post_header, 0) != previous_height + 1 ||
            !std::equal(expected_pre_hash.begin(), expected_pre_hash.end(),
                        post_header.begin() + layout::previous_block_offset)) {
            throw std::invalid_argument("Nil proof requires consecutive linked block headers");
        }
        return {pre, post, previous_height, read_u64(post_header, layout::timestamp_offset)};
    }

    // Bind both state roots to the expected consecutive headers, followed by
    // the verifier's complete ordered sequence of storage changes. Obtain
    // setup_count from the selected circuit shape to enforce exact arity even
    // when the final storage change consists entirely of zero bytes.
    template<typename Field>
    std::vector<std::vector<typename Field::value_type>> nil_verified_storage_batch_inputs(
        std::span<const std::uint8_t> pre_header, std::span<const std::uint8_t> expected_pre_hash,
        std::span<const std::uint8_t> post_header, std::span<const std::uint8_t> expected_post_hash,
        std::uint32_t shard, std::size_t setup_count, std::span<const nil_storage_change> changes) {
        if (changes.size() != setup_count) {
            throw std::invalid_argument("Nil storage change count differs from verifier setup");
        }
        const auto headers =
            nil_verified_header_pair(pre_header, expected_pre_hash, post_header, expected_post_hash, shard);
        std::vector<typename Field::value_type> column;
        column.insert(column.end(), headers.before.smart_contracts_root.begin(),
                      headers.before.smart_contracts_root.end());
        column.insert(column.end(), headers.after.smart_contracts_root.begin(),
                      headers.after.smart_contracts_root.end());
        for (const auto &change : changes) {
            const auto statement = change.bytes();
            column.insert(column.end(), statement.begin(), statement.end());
        }
        return {std::move(column)};
    }

    template<typename Field>
    std::vector<std::vector<typename Field::value_type>> nil_verified_storage_replacement_inputs(
        std::span<const std::uint8_t> pre_header, std::span<const std::uint8_t> expected_pre_hash,
        std::span<const std::uint8_t> post_header, std::span<const std::uint8_t> expected_post_hash,
        std::uint32_t shard, const nil_storage_change &change) {
        return nil_verified_storage_batch_inputs<Field>(pre_header, expected_pre_hash, post_header, expected_post_hash,
                                                        shard, 1, std::span(&change, 1));
    }
}    // namespace nil::blueprint::bbf
