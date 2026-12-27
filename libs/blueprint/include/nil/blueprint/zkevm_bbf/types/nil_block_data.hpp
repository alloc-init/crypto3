#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <type_traits>

namespace nil::blueprint::bbf {
    // Nil node d67cbbe8, nil/internal/types/block_encoding.go. Generated SSZ
    // places Value behind a variable-field offset; its payload is a uint256.
    template<typename Byte>
    struct nil_block_data_roots {
        static constexpr std::size_t hash_size = 32;
        static constexpr std::size_t previous_block_offset = 8;
        static constexpr std::size_t smart_contracts_offset = previous_block_offset + hash_size;
        static constexpr std::size_t in_transactions_offset = smart_contracts_offset + hash_size;
        static constexpr std::size_t out_transactions_offset = in_transactions_offset + hash_size;
        static constexpr std::size_t receipts_offset = out_transactions_offset + hash_size + 8;
        // Receipts, child blocks, main chain, config, Bloom and timestamp.
        static constexpr std::size_t timestamp_offset = receipts_offset + 4 * hash_size + 256;
        static constexpr std::size_t gas_price_offset_position = timestamp_offset + 8;
        static constexpr std::size_t gas_price_start = gas_price_offset_position + 4;
        static constexpr std::size_t encoded_size = gas_price_start + 32;
        static constexpr std::array<std::uint8_t, 4> gas_price_offset_bytes = {
            std::uint8_t(gas_price_start), std::uint8_t(gas_price_start >> 8), std::uint8_t(gas_price_start >> 16),
            std::uint8_t(gas_price_start >> 24)};

        using digest = std::array<Byte, hash_size>;
        digest smart_contracts_root;
        digest in_transactions_root;
        digest out_transactions_root;
        digest receipts_root;

        static void check_size(std::size_t size) {
            if (size != encoded_size) {
                throw std::invalid_argument("Nil BlockData SSZ must contain exactly 572 bytes");
            }
        }

        static nil_block_data_roots read(std::span<const Byte> block_data) {
            check_size(block_data.size());
            if constexpr (std::is_same_v<Byte, std::uint8_t>) {
                if (!std::equal(gas_price_offset_bytes.begin(), gas_price_offset_bytes.end(),
                                block_data.begin() + gas_price_offset_position)) {
                    throw std::invalid_argument("Invalid Nil BlockData SSZ gas price offset");
                }
            }
            nil_block_data_roots result;
            std::copy_n(block_data.begin() + smart_contracts_offset, hash_size, result.smart_contracts_root.begin());
            std::copy_n(block_data.begin() + in_transactions_offset, hash_size, result.in_transactions_root.begin());
            std::copy_n(block_data.begin() + out_transactions_offset, hash_size, result.out_transactions_root.begin());
            std::copy_n(block_data.begin() + receipts_offset, hash_size, result.receipts_root.begin());
            return result;
        }
    };
}    // namespace nil::blueprint::bbf
