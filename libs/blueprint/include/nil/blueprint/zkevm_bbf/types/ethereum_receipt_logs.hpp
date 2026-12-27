#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <stdexcept>
#include <vector>

#include <nil/blueprint/zkevm_bbf/types/ethereum_rlp.hpp>

namespace nil::blueprint::bbf {
    struct ethereum_receipt_log_shape {
        std::size_t topics, data_bytes;
        bool operator==(const ethereum_receipt_log_shape &) const = default;
    };

    struct ethereum_receipt_log {
        std::array<std::uint8_t, 20> address {};
        std::vector<ethereum_rlp::digest> topics;
        ethereum_rlp::bytes data;
    };

    // Retain original wire locations so the receipt's trie and Bloom verifier
    // can bind its Keccak inputs directly to the authenticated receipt bytes.
    template<typename Visitor>
    void visit_ethereum_receipt_logs(ethereum_rlp::view encoded_logs, Visitor visit) {
        using namespace ethereum_rlp;
        for (auto log : split_list(encoded_logs)) {
            const auto fields = split_list(log);
            if (fields.size() != 3)
                throw std::invalid_argument("Invalid Ethereum log");
            const auto address = string_value(fields[0]);
            if (address.size() != 20)
                throw std::invalid_argument("Invalid Ethereum log address");
            auto topics = split_list(fields[1]);
            if (topics.size() > 4)
                throw std::invalid_argument("Too many Ethereum log topics");
            for (auto &topic : topics) {
                topic = string_value(topic);
                if (topic.size() != 32)
                    throw std::invalid_argument("Invalid Ethereum log topic");
            }
            visit(address, topics, string_value(fields[2]));
        }
    }

    inline std::vector<ethereum_receipt_log_shape> receipt_log_shapes(const std::vector<ethereum_receipt_log> &logs) {
        std::vector<ethereum_receipt_log_shape> shape;
        for (const auto &log : logs)
            shape.push_back({log.topics.size(), log.data.size()});
        return shape;
    }

    inline std::size_t receipt_log_field_count(const std::vector<ethereum_receipt_log_shape> &shape) {
        std::size_t count = 1;
        for (const auto &log : shape) {
            if (log.topics > 4)
                throw std::invalid_argument("Too many receipt log topics");
            const auto header = 22 + 32 * log.topics;
            const auto remaining = std::numeric_limits<std::size_t>::max() - count;
            if (header > remaining || log.data_bytes > remaining - header)
                throw std::length_error("Receipt log encoding exceeds host capacity");
            count += header + log.data_bytes;
        }
        return count;
    }

    template<typename Value>
    std::vector<Value> receipt_log_fields(const std::vector<ethereum_receipt_log> &logs) {
        std::vector<Value> fields;
        fields.reserve(receipt_log_field_count(receipt_log_shapes(logs)));
        fields.emplace_back(logs.size());
        for (const auto &log : logs) {
            for (auto byte : log.address)
                fields.emplace_back(byte);
            fields.emplace_back(log.topics.size());
            for (const auto &topic : log.topics)
                for (auto byte : topic)
                    fields.emplace_back(byte);
            fields.emplace_back(log.data.size());
            for (auto byte : log.data)
                fields.emplace_back(byte);
        }
        return fields;
    }
}    // namespace nil::blueprint::bbf
