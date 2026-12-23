#pragma once

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <vector>

#include <nil/blueprint/zkevm_bbf/types/nil_ordered_trie.hpp>

namespace nil::blueprint::bbf {
    struct nil_smart_contract_layout {
        static constexpr std::size_t encoded_size = 205;
        static constexpr std::size_t storage_root_offset = 85;
        static constexpr std::size_t code_hash_offset = storage_root_offset + 32;
    };

    // Nil d67cbbe8. Account and storage keys both have 64 nibbles. Their leaves
    // hold either a 205-byte SmartContract or a 32-byte Uint256, so every node
    // in either trie, even a leaf with an empty path, has a hashed reference.
    struct nil_state_path_node {
        enum class kind : std::uint8_t { leaf, extension, branch };
        kind type;
        std::size_t nibbles = 0;
        std::uint16_t children = 0;
        unsigned slot = 0;

        std::vector<std::uint8_t> header() const {
            std::vector<std::uint8_t> bytes {static_cast<std::uint8_t>(type)};
            auto offset = [&](std::uint32_t x) { nil_trie_detail::append_offset(bytes, x); };
            offset(8);
            if (type == kind::branch) {
                offset(72 + 32 * std::popcount(children));
                std::uint32_t start = 64;
                for (unsigned i = 0; i < 16; ++i) {
                    offset(start);
                    start += 32 * ((children >> i) & 1);
                }
            } else {
                offset(14 + nibbles / 2);
                offset(6);
                bytes.push_back(nibbles % 2);
            }
            return bytes;
        }

        // Start of selected child reference (or leaf data) inside tagged SSZ.
        std::size_t payload_offset() const {
            if (type == kind::branch) {
                return 73 + 32 * std::popcount(children & ((1u << slot) - 1));
            }
            return 15 + nibbles / 2;
        }

        std::size_t encoded_size(std::size_t value_size) const {
            if (type == kind::branch) {
                return 73 + 32 * std::popcount(children);
            }
            return payload_offset() + (type == kind::leaf ? value_size : 32);
        }
    };

    struct nil_state_path {
        using proof_bytes = std::vector<std::vector<std::uint8_t>>;
        using kind = nil_state_path_node::kind;
        std::vector<nil_state_path_node> nodes;

        void validate(std::size_t value_size) const {
            if ((value_size != 32 && value_size != nil_smart_contract_layout::encoded_size) || nodes.empty() ||
                nodes.size() > 65) {
                throw std::invalid_argument("Invalid Nil state membership path length or record size");
            }
            std::size_t depth = 0;
            for (std::size_t i = 0; i < nodes.size(); ++i) {
                const auto &node = nodes[i];
                if ((i + 1 == nodes.size()) != (node.type == kind::leaf)) {
                    throw std::invalid_argument("Nil membership path must terminate at exactly one leaf");
                }
                if (node.type == kind::branch) {
                    if (node.slot >= 16 || std::popcount(node.children) < 2 ||
                        ((node.children >> node.slot) & 1) == 0 || depth == 64) {
                        throw std::invalid_argument("Invalid Nil membership branch");
                    }
                    ++depth;
                } else {
                    if (node.nibbles > 64 - depth ||
                        (node.type != kind::leaf &&
                         (node.type != kind::extension || node.nibbles == 0 || nodes[i + 1].type != kind::branch))) {
                        throw std::invalid_argument("Invalid Nil membership path segment");
                    }
                    depth += node.nibbles;
                }
            }
            if (depth != 64) {
                throw std::invalid_argument("Nil membership proof must consume all 64 key nibbles");
            }
        }

        // Derive the verifier-key shape from node sizes, branch occupancy and
        // selected child slots only. All path bytes and references are witnessed.
        static nil_state_path parse(const proof_bytes &proof, std::span<const std::uint8_t, 32> key,
                                    std::size_t value_size) {
            nil_state_path shape;
            std::size_t depth = 0;
            for (const auto &raw : proof) {
                if (raw.size() < 15 || depth > 64 || raw.front() > 2 || shape.nodes.size() == 65) {
                    throw std::invalid_argument("Invalid Nil state proof node");
                }
                auto offset = [&](std::size_t pos) {
                    std::uint32_t result = 0;
                    for (unsigned j = 0; j < 4; ++j) {
                        result |= std::uint32_t(raw.at(pos + j)) << (8 * j);
                    }
                    return result;
                };
                nil_state_path_node node {static_cast<kind>(raw[0])};
                if (node.type == kind::branch) {
                    if (raw.size() < 73 || depth >= 64) {
                        throw std::invalid_argument("Truncated Nil proof branch or key");
                    }
                    node.slot = (key[depth / 2] >> (depth % 2 == 0 ? 4 : 0)) & 15;
                    for (unsigned j = 0; j < 16; ++j) {
                        const auto begin = offset(9 + j * 4);
                        const auto end = j == 15 ? raw.size() - 9 : offset(9 + (j + 1) * 4);
                        if (end < begin || (end != begin && end - begin != 32)) {
                            throw std::invalid_argument("Invalid Nil state branch reference size");
                        }
                        if (end > begin) {
                            node.children |= std::uint16_t(1u << j);
                        }
                    }
                    ++depth;
                } else {
                    const auto end = offset(5);
                    if (end < 14 || end > 46 || raw[13] > 1 || raw[14] > (raw[13] ? 15 : 0)) {
                        throw std::invalid_argument("Invalid Nil proof path framing");
                    }
                    node.nibbles = (end - 14) * 2 + raw[13];
                    depth += node.nibbles;
                }
                const auto header = node.header();
                if (raw.size() != node.encoded_size(value_size) ||
                    !std::equal(header.begin(), header.end(), raw.begin())) {
                    throw std::invalid_argument("Noncanonical Nil state proof node framing");
                }
                shape.nodes.push_back(node);
            }
            shape.validate(value_size);
            return shape;
        }
    };

    struct nil_state_membership_shape {
        nil_state_path account;
        std::optional<nil_state_path> storage;
    };
}    // namespace nil::blueprint::bbf
