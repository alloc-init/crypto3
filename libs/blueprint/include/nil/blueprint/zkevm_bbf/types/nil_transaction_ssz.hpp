#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <type_traits>
#include <vector>

#include <nil/blueprint/zkevm_bbf/types/nil_ssz.hpp>

namespace nil::blueprint::bbf {
    // Nil d67cbbe, nil/internal/types/{transaction.go,transaction_encoding.go}.
    // Lengths describe canonical MarshalSSZ output; list counts are element counts.
    struct nil_transaction_shape {
        std::uint8_t flags {};
        std::size_t data_size {};
        std::size_t token_count {};
        std::size_t request_count {};
        std::size_t signature_size {};

        static constexpr std::size_t fixed_size = 185;
        static constexpr std::size_t external_fixed_size = 77;
        static constexpr std::size_t to_offset = 33;
        static constexpr std::size_t data_offset_position = 69;
        static constexpr std::size_t token_offset_position = 165;
        static constexpr std::size_t requests_offset_position = 177;
        static constexpr std::size_t signature_offset_position = 181;
        static constexpr std::size_t token_size = 52;
        static constexpr std::size_t request_size = 28;

        bool is_internal() const {
            return (flags & 1u) != 0;
        }

        void validate() const {
            if (data_size > 24576 || token_count > 256 || request_count > 4096 || signature_size > 256) {
                throw std::invalid_argument("Nil Transaction exceeds SSZ list bounds");
            }
        }

        std::size_t size() const {
            validate();
            return fixed_size + data_size + token_size * token_count + request_size * request_count + signature_size;
        }

        std::size_t hash_size() const {
            validate();
            return is_internal() ? size() : external_fixed_size + data_size + signature_size;
        }

        static nil_transaction_shape parse(std::span<const std::uint8_t> record) {
            if (record.size() < fixed_size) {
                throw std::invalid_argument("Truncated Nil Transaction SSZ");
            }
            const auto data = nil_ssz::read_offset(record, data_offset_position);
            const auto tokens = nil_ssz::read_offset(record, token_offset_position);
            const auto requests = nil_ssz::read_offset(record, requests_offset_position);
            const auto signature = nil_ssz::read_offset(record, signature_offset_position);
            if (data != fixed_size || tokens < data || requests < tokens || signature < requests ||
                signature > record.size() || (requests - tokens) % token_size ||
                (signature - requests) % request_size) {
                throw std::invalid_argument("Invalid canonical Nil Transaction SSZ offsets");
            }
            nil_transaction_shape shape {record[0], tokens - data, (requests - tokens) / token_size,
                                         (signature - requests) / request_size, record.size() - signature};
            shape.validate();
            return shape;
        }

        // A circuit using this shape must bind every byte emitted here in the input record.
        template<typename Visit>
        void for_fixed_bytes(Visit visit) const {
            validate();
            visit(0, flags);
            const std::size_t tokens = fixed_size + data_size;
            const std::size_t requests = tokens + token_count * token_size;
            nil_ssz::visit_offset(data_offset_position, fixed_size, visit);
            nil_ssz::visit_offset(token_offset_position, tokens, visit);
            nil_ssz::visit_offset(requests_offset_position, requests, visit);
            nil_ssz::visit_offset(signature_offset_position, requests + request_count * request_size, visit);
        }

        template<typename Byte>
        std::vector<Byte> hash_preimage(std::span<const Byte> record) const {
            if (record.size() != size()) {
                throw std::invalid_argument("Nil Transaction SSZ length disagrees with shape");
            }
            if constexpr (std::is_same_v<Byte, std::uint8_t>) {
                for_fixed_bytes([&](std::size_t pos, std::uint8_t expected) {
                    if (record[pos] != expected) {
                        throw std::invalid_argument("Nil Transaction SSZ disagrees with shape");
                    }
                });
            }
            if (is_internal()) {
                return {record.begin(), record.end()};
            }

            std::vector<Byte> external;
            external.reserve(hash_size());
            // Transaction.toExternal gives Deploy priority over Refund.
            external.emplace_back((flags & 2u) ? 1 : (flags & 4u) ? 2 : 0);
            external.insert(external.end(), record.begin() + 1, record.begin() + data_offset_position);
            for (const auto offset : {external_fixed_size, external_fixed_size + data_size}) {
                for (std::size_t i = 0; i < 4; ++i) {
                    external.emplace_back(static_cast<std::uint8_t>(offset >> (8 * i)));
                }
            }
            external.insert(external.end(), record.begin() + fixed_size, record.begin() + fixed_size + data_size);
            external.insert(external.end(), record.end() - signature_size, record.end());
            return external;
        }
    };
}    // namespace nil::blueprint::bbf
