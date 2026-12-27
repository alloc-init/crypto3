#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <type_traits>
#include <vector>

#include <nil/blueprint/zkevm_bbf/types/nil_ssz.hpp>

namespace nil::blueprint::bbf {
    // Canonical output of Nil d67cbbe, nil/internal/types/{receipt,log}_encoding.go.
    struct nil_receipt_shape {
        struct log_shape {
            static constexpr std::size_t data_limit = 6000;
            std::size_t topic_count {};
            std::size_t data_size {};

            std::size_t size() const {
                if (topic_count > 4 || data_size > data_limit) {
                    throw std::invalid_argument("Nil Log exceeds SSZ list bounds");
                }
                return 28 + 32 * topic_count + data_size;
            }
        };

        struct debug_shape {
            std::size_t message_size {};
            std::size_t data_count {};

            std::size_t size() const {
                if (message_size > 6000 || data_count > 6000) {
                    throw std::invalid_argument("Nil DebugLog exceeds SSZ list bounds");
                }
                // The generated SSZ represents each uint256 as a variable field.
                return 8 + message_size + (4 + 32) * data_count;
            }
        };

        std::vector<log_shape> logs;
        std::vector<debug_shape> debug_logs;

        static constexpr std::size_t success_offset = 0;
        static constexpr std::size_t bloom_offset = 17;
        static constexpr std::size_t bloom_size = 256;
        static constexpr std::size_t fixed_size = 345;
        static constexpr std::size_t logs_start = fixed_size + 32;    // Forwarded uint256
        static constexpr std::size_t list_limit = 1000;

        static nil_receipt_shape parse(std::span<const std::uint8_t> bytes) {
            if (bytes.size() < logs_start || bytes[success_offset] > 1 ||
                nil_ssz::read_offset(bytes, 13) != fixed_size || nil_ssz::read_offset(bytes, 273) != logs_start) {
                throw std::invalid_argument("Invalid canonical Nil Receipt SSZ header");
            }
            const auto debug_start = nil_ssz::read_offset(bytes, 277);
            if (debug_start < logs_start || debug_start > bytes.size()) {
                throw std::invalid_argument("Invalid Nil Receipt debug logs offset");
            }
            nil_receipt_shape shape;
            nil_ssz::read_list(bytes.subspan(logs_start, debug_start - logs_start), list_limit, [&](auto record) {
                const auto topics = nil_ssz::read_offset(record, 20);
                const auto data = nil_ssz::read_offset(record, 24);
                if (topics != 28 || data < topics || data > record.size() || (data - topics) % 32) {
                    throw std::invalid_argument("Invalid canonical Nil Log offsets");
                }
                log_shape log {(data - topics) / 32, record.size() - data};
                log.size();
                shape.logs.push_back(log);
            });
            nil_ssz::read_list(bytes.subspan(debug_start), list_limit, [&](auto record) {
                const auto message = nil_ssz::read_offset(record, 0);
                const auto data = nil_ssz::read_offset(record, 4);
                if (message != 8 || data < message || data > record.size()) {
                    throw std::invalid_argument("Invalid canonical Nil DebugLog offsets");
                }
                debug_shape log {data - message, 0};
                nil_ssz::read_list(record.subspan(data), 6000, [&](auto integer) {
                    if (integer.size() != 32) {
                        throw std::invalid_argument("Nil DebugLog uint256 requires 32 bytes");
                    }
                    ++log.data_count;
                });
                log.size();
                shape.debug_logs.push_back(log);
            });
            return shape;
        }

        std::size_t size() const {
            return logs_start + list_size(logs) + list_size(debug_logs);
        }

        // Bind success_offset as a boolean separately; its value is not part of the shape.
        template<typename Visit>
        void for_fixed_bytes(Visit visit) const {
            const std::size_t debug_start = logs_start + list_size(logs);
            list_size(debug_logs);
            nil_ssz::visit_offset(13, fixed_size, visit);
            nil_ssz::visit_offset(273, logs_start, visit);
            nil_ssz::visit_offset(277, debug_start, visit);
            const auto offsets = [&](const auto &list, std::size_t start, auto fields) {
                std::size_t pos = 4 * list.size();
                for (std::size_t i = 0; i < list.size(); ++i) {
                    nil_ssz::visit_offset(start + 4 * i, pos, visit);
                    fields(list[i], start + pos);
                    pos += list[i].size();
                }
            };
            offsets(logs, logs_start, [&](const log_shape &log, std::size_t pos) {
                nil_ssz::visit_offset(pos + 20, 28, visit);
                nil_ssz::visit_offset(pos + 24, 28 + 32 * log.topic_count, visit);
            });
            offsets(debug_logs, debug_start, [&](const debug_shape &log, std::size_t pos) {
                const auto data = 8 + log.message_size;
                nil_ssz::visit_offset(pos, 8, visit);
                nil_ssz::visit_offset(pos + 4, data, visit);
                for (std::size_t i = 0; i < log.data_count; ++i) {
                    nil_ssz::visit_offset(pos + data + 4 * i, 4 * log.data_count + 32 * i, visit);
                }
            });
        }

        template<typename Byte, typename Visit>
        void bloom_preimages(std::span<const Byte> record, Visit visit) const {
            if (size() != record.size()) {
                throw std::invalid_argument("Nil Receipt SSZ length disagrees with shape");
            }
            if constexpr (std::is_same_v<Byte, std::uint8_t>) {
                if (record[success_offset] > 1) {
                    throw std::invalid_argument("Nil Receipt success must be a boolean");
                }
                for_fixed_bytes([&](std::size_t pos, std::uint8_t value) {
                    if (record[pos] != value) {
                        throw std::invalid_argument("Nil Receipt SSZ disagrees with shape");
                    }
                });
            }
            auto pos = logs_start + 4 * logs.size();
            for (const auto &log : logs) {
                visit(record.subspan(pos, 20));
                for (std::size_t i = 0; i < log.topic_count; ++i) {
                    visit(record.subspan(pos + 28 + 32 * i, 32));
                }
                pos += log.size();
            }
        }

    private:
        template<typename Log>
        static std::size_t list_size(const std::vector<Log> &list) {
            if (list.size() > list_limit) {
                throw std::invalid_argument("Nil Receipt exceeds SSZ log count");
            }
            std::size_t bytes = 4 * list.size();
            for (const auto &log : list) {
                bytes += log.size();
            }
            return bytes;
        }
    };
}    // namespace nil::blueprint::bbf
