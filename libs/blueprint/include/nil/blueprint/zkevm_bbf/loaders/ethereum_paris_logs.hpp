#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <vector>

#include <nil/blueprint/zkevm_bbf/types/ethereum_hash.hpp>
#include <nil/blueprint/zkevm_bbf/types/ethereum_receipt_logs.hpp>

namespace nil::blueprint::bbf {
    namespace ethereum_paris_detail {
        inline ethereum_rlp::bytes typed_payload(unsigned type, ethereum_rlp::bytes payload) {
            if (type)
                payload.insert(payload.begin(), static_cast<std::uint8_t>(type));
            return payload;
        }

        inline ethereum_rlp::bytes paris_receipt(unsigned type, std::uint64_t cumulative_gas, bool success,
                                                 const std::vector<ethereum_receipt_log> &logs,
                                                 std::array<std::uint8_t, 256> &block_bloom) {
            using namespace ethereum_rlp;
            std::array<std::uint8_t, 256> bloom {};
            auto add_to_bloom = [&](view element) {
                const digest hash = crypto3::hash<ethereum_keccak>(element.begin(), element.end());
                for (std::size_t i = 0; i < 6; i += 2) {
                    const auto bit = ((std::size_t(hash[i]) << 8) | hash[i + 1]) & 2047;
                    bloom[255 - bit / 8] |= std::uint8_t(1u << (bit % 8));
                }
            };

            std::vector<bytes> encoded_logs;
            // A reverted or exceptional call discards all logs, including earlier LOG instructions.
            if (success && !logs.empty()) {
                encoded_logs.reserve(logs.size());
                for (const auto &log : logs) {
                    if (log.topics.size() > 4)
                        throw std::invalid_argument("Ethereum LOG accepts at most four topics");
                    add_to_bloom(log.address);
                    std::vector<bytes> topics;
                    topics.reserve(log.topics.size());
                    for (const auto &topic : log.topics) {
                        add_to_bloom(topic);
                        topics.push_back(encode_bytes(topic));
                    }
                    encoded_logs.push_back(
                        encode_list({encode_bytes(log.address), encode_list(topics), encode_bytes(log.data)}));
                }
                for (std::size_t i = 0; i < bloom.size(); ++i)
                    block_bloom[i] |= bloom[i];
            }
            return typed_payload(type, encode_list({encode_uint(success ? 1 : 0), encode_uint(cumulative_gas),
                                                    encode_bytes(bloom), encode_list(encoded_logs)}));
        }
    }    // namespace ethereum_paris_detail
}    // namespace nil::blueprint::bbf
