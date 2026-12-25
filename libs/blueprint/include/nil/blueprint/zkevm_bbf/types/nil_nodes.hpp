#pragma once

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <numeric>
#include <span>
#include <utility>
#include <stdexcept>
#include <vector>

#include <nil/blueprint/zkevm_bbf/types/mpt_common.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_ssz.hpp>
#include <nil/crypto3/container/mpt/ordered_trie.hpp>

namespace nil::blueprint::bbf::mpt {
    namespace nil_trie_detail {
        // Node SSZ offsets are relative to the container, excluding its one-byte kind prefix.
        template<typename Byte>
        void append_offset(std::vector<Byte> &encoded, std::uint32_t offset) {
            for (std::size_t i = 0; i < 4; ++i) {
                encoded.emplace_back((offset >> (8 * i)) & 255);
            }
        }

        template<typename Byte>
        std::vector<Byte> encode_path_node(std::uint8_t kind, mpt::view nibbles, std::span<const Byte> value) {
            // Path has a variable byte list, a shifted flag and a separate first nibble.
            const auto shifted = nibbles.size() % 2;
            std::vector<Byte> node {Byte(kind)};
            append_offset(node, 8);
            append_offset(node, 8 + 6 + nibbles.size() / 2);
            append_offset(node, 6);
            node.emplace_back(shifted);
            node.emplace_back(shifted ? nibbles.front() : 0);
            for (std::size_t i = shifted; i < nibbles.size(); i += 2)
                node.emplace_back(16 * nibbles[i] + nibbles[i + 1]);
            node.insert(node.end(), value.begin(), value.end());
            return node;
        }

        template<typename Byte>
        std::vector<Byte> encode_branch(const std::array<std::vector<Byte>, 16> &children) {
            // Equal-length keys cannot terminate at a branch.
            std::uint32_t children_size = 4 * children.size();
            for (const auto &child : children) {
                children_size += child.size();
            }
            std::vector<Byte> node {Byte(2)};
            append_offset(node, 8);
            append_offset(node, 8 + children_size);
            std::uint32_t child_offset = 4 * children.size();
            for (const auto &child : children) {
                append_offset(node, child_offset);
                child_offset += child.size();
            }
            for (const auto &child : children) {
                node.insert(node.end(), child.begin(), child.end());
            }
            return node;
        }

        inline void check_leaf_size(std::size_t size) {
            if (size > 100'000'000) {
                throw std::length_error("Nil MPT leaf exceeds its SSZ data limit");
            }
        }

        inline std::array<std::uint8_t, 8> body_key(std::size_t index) {
            std::array<std::uint8_t, 8> key {};
            for (std::size_t i = 0; i < key.size(); ++i)
                key[i] = static_cast<std::uint8_t>(static_cast<std::uint64_t>(index) >> (8 * i));
            return key;
        }

        // Circuit sizing walks the same compressed paths without materializing the records.
        template<typename Visit>
        struct node_sizes {
            std::span<const std::size_t> lengths;
            Visit visit;

            std::size_t leaf(mpt::view path, std::size_t index) const {
                check_leaf_size(lengths[index]);
                return 1 + 8 + 6 + path.size() / 2 + lengths[index];
            }

            std::size_t extension(mpt::view path, std::size_t child) const {
                return 1 + 8 + 6 + path.size() / 2 + child;
            }

            std::size_t branch(const std::array<std::size_t, 16> &children) const {
                return std::accumulate(children.begin(), children.end(), std::size_t(1 + 8 + 64));
            }

            std::size_t reference(std::size_t encoded) {
                if (encoded < mpt::inline_limit)
                    return encoded;
                visit(encoded);
                return mpt::inline_limit;
            }

            void empty_root() const {
            }

            void root(std::size_t encoded) {
                reference(encoded);
            }
        };

        template<typename Visit>
        void visit_hash_sizes(std::span<const std::size_t> lengths, Visit visit) {
            crypto3::containers::mpt::ordered_root(lengths.size(), body_key,
                                                   node_sizes<Visit> {lengths, std::move(visit)});
        }
    }    // namespace nil_trie_detail

    // Ordered SSZ records may be shorter than a digest. State records have
    // separate length and reference checks in the authenticated trie policy.
    template<typename Byte>
    struct nil_ordered_encoding {
        using byte_type = Byte;
        // Nil pads a short root on the left. Larger roots use the same
        // commitment as an internal node.
        std::array<Byte, inline_limit> ordered_root(this const auto &policy, std::span<const Byte> encoded) {
            if (encoded.size() >= inline_limit) {
                return policy.hash(encoded);
            }
            std::array<Byte, inline_limit> root {};
            std::copy_backward(encoded.begin(), encoded.end(), root.end());
            return root;
        }

        static auto ordered_key(std::size_t index) {
            return nil_trie_detail::body_key(index);
        }

        static std::array<Byte, inline_limit> empty_root() {
            return {};
        }

        static std::vector<Byte> ordered_short_node(view path, std::span<const Byte> value, bool leaf) {
            if (leaf)
                nil_trie_detail::check_leaf_size(value.size());
            return nil_trie_detail::encode_path_node<Byte>(leaf ? 0 : 1, path, value);
        }

        static std::vector<Byte> ordered_branch(const std::array<std::vector<Byte>, 16> &children) {
            return nil_trie_detail::encode_branch(children);
        }
    };

    struct nil_smart_contract_layout {
        static constexpr std::size_t encoded_size = 205;
        static constexpr std::size_t storage_root_offset = 85;
        static constexpr std::size_t code_hash_offset = storage_root_offset + 32;
    };

    // Nil d67cbbe8. Account and storage keys both have 64 nibbles. Their leaves
    // hold either a 205-byte SmartContract or a 32-byte Uint256, so every node
    // in either trie, even a leaf with an empty path, has a hashed reference.
    struct nil_state_path_node {
        using kind = mpt::node_kind;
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

        static constexpr bool valid_record_size(std::size_t size) {
            return size == 32 || size == nil_smart_contract_layout::encoded_size;
        }

        static constexpr bool valid_short_node(kind type, std::size_t nibbles, std::size_t size) {
            if (type == kind::leaf)
                return nibbles <= 64 && valid_record_size(size);
            return type == kind::extension && nibbles > 0 && nibbles < 64 && size == 32;
        }

        // Check the same tagged SSZ framing for native traversal and circuit sizing.
        // The selected branch slot and the key are deliberately independent of the framing.
        static nil_state_path_node parse(mpt::view raw) {
            if (raw.size() < 15 || raw.front() > static_cast<std::uint8_t>(kind::branch))
                throw std::invalid_argument("Invalid Nil state proof node");
            nil_state_path_node node {static_cast<kind>(raw.front())};
            if (node.type == kind::branch) {
                unsigned index = 0;
                nil_ssz::read_list(raw.subspan(9), 16, [&](mpt::view child) {
                    if (!child.empty()) {
                        if (child.size() != 32)
                            throw std::invalid_argument("Invalid Nil state branch reference size");
                        node.children |= std::uint16_t(1u << index);
                    }
                    ++index;
                });
                if (index != 16 || std::popcount(node.children) < 2)
                    throw std::invalid_argument("Invalid Nil state branch");
            } else {
                const auto end = nil_ssz::read_offset(raw, 5);
                if (end < 14 || end > 46 || raw[13] > 1 || raw[14] > (raw[13] ? 15 : 0))
                    throw std::invalid_argument("Invalid Nil proof path framing");
                node.nibbles = (end - 14) * 2 + raw[13];
                if (raw.size() < node.payload_offset() ||
                    !valid_short_node(node.type, node.nibbles, raw.size() - node.payload_offset()))
                    throw std::invalid_argument("Invalid Nil state path or payload length");
            }
            const auto header = node.header();
            if (!std::equal(header.begin(), header.end(), raw.begin()))
                throw std::invalid_argument("Noncanonical Nil state proof node framing");
            return node;
        }
    };
}    // namespace nil::blueprint::bbf::mpt
