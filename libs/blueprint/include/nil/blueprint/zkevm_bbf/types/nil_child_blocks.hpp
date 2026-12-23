#pragma once

#include <array>
#include <cstdint>
#include <limits>
#include <span>
#include <stdexcept>
#include <vector>

#include <nil/blueprint/zkevm_bbf/types/nil_ordered_trie.hpp>

namespace nil::blueprint::bbf {
    // d67cbbe BlockGenerator.prepareExecutionState assigns Proposal.ShardHashes
    // keys 1..n. ShardId.Bytes is two bytes in big-endian order and each SSZ
    // value is the unmodified 32-byte child block hash.
    inline std::array<std::uint8_t, 32>
        nil_child_blocks_root(std::span<const std::array<std::uint8_t, 32>> child_hashes) {
        if (child_hashes.size() > std::numeric_limits<std::uint16_t>::max()) {
            throw std::invalid_argument("Nil child shard IDs must fit the two-byte trie key");
        }
        std::vector<nil_trie_detail::indexed_key> keys(child_hashes.size());
        for (std::size_t i = 0; i < keys.size(); ++i) {
            const auto shard = static_cast<std::uint16_t>(i + 1);
            keys[i].bytes[0] = static_cast<std::uint8_t>(shard >> 8);
            keys[i].bytes[1] = static_cast<std::uint8_t>(shard);
            keys[i].index = i;
        }
        return nil_trie_detail::keyed_root<std::uint8_t>(keys, 4, child_hashes, nil_poseidon_hash);
    }
}    // namespace nil::blueprint::bbf
