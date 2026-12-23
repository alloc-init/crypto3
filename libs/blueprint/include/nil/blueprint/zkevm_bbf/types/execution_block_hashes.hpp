#pragma once

#include <algorithm>
#include <array>
#include <set>
#include <stdexcept>
#include <vector>
#include <nil/blueprint/zkevm_bbf/types/zkevm_word.hpp>

namespace nil::blueprint::bbf {
    inline constexpr std::size_t block_hash_record_limbs = 32;

    // Public rows for the verifier's requested heights, reconstructed from its
    // authenticated header chain. Both uint256 words use big-endian uint16 limbs.
    template<typename Value>
    auto execution_block_hash_records(const std::vector<std::pair<zkevm_word_type, zkevm_word_type>> &records) {
        std::set<zkevm_word_type> heights;
        std::vector<std::array<Value, block_hash_record_limbs>> result;
        result.reserve(records.size());
        for (const auto &[height, hash] : records) {
            if (!heights.insert(height).second)
                throw std::invalid_argument("Repeated public BLOCKHASH query height");
            auto &cells = result.emplace_back();
            const auto key = w_to_16(height), value = w_to_16(hash);
            std::copy(key.begin(), key.end(), cells.begin());
            std::copy(value.begin(), value.end(), cells.begin() + 16);
        }
        return result;
    }

    template<typename Value>
    void append_execution_block_hash_records(std::vector<Value> &public_column,
                                             const std::vector<std::pair<zkevm_word_type, zkevm_word_type>> &records) {
        for (const auto &row : execution_block_hash_records<Value>(records))
            public_column.insert(public_column.end(), row.begin(), row.end());
    }
}    // namespace nil::blueprint::bbf
