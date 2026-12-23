#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <numeric>
#include <span>
#include <stdexcept>
#include <vector>

#include <nil/blueprint/zkevm_bbf/types/nil_trie_hash.hpp>

namespace nil::blueprint::bbf {
    namespace nil_trie_detail {
        struct indexed_key {
            std::array<std::uint8_t, 8> bytes;
            std::size_t index;

            std::uint8_t nibble(std::size_t position) const {
                const auto byte = bytes[position / 2];
                return position % 2 == 0 ? byte >> 4 : byte & 15;
            }
        };

        // Node SSZ offsets are relative to the container, excluding its one-byte kind prefix.
        template<typename Byte>
        void append_offset(std::vector<Byte> &encoded, std::uint32_t offset) {
            for (std::size_t i = 0; i < 4; ++i) {
                encoded.emplace_back((offset >> (8 * i)) & 255);
            }
        }

        template<typename Byte>
        std::vector<Byte> encode_path_node(std::uint8_t kind, const indexed_key &key, std::size_t begin,
                                           std::size_t end, std::span<const Byte> value) {
            // Path has a variable byte list, a shifted flag and a separate first nibble.
            const auto nibble_count = end - begin;
            const auto shifted = nibble_count % 2;
            std::vector<Byte> node {Byte(kind)};
            append_offset(node, 8);
            append_offset(node, 8 + 6 + nibble_count / 2);
            append_offset(node, 6);
            node.emplace_back(shifted);
            node.emplace_back(shifted ? key.nibble(begin) : 0);
            for (std::size_t i = begin + shifted; i < end; i += 2) {
                node.emplace_back(16 * key.nibble(i) + key.nibble(i + 1));
            }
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

        inline std::vector<indexed_key> ordered_keys(std::size_t count) {
            std::vector<indexed_key> keys(count);
            for (std::size_t i = 0; i < count; ++i) {
                keys[i].index = i;
                const auto index = static_cast<std::uint64_t>(i);
                for (std::size_t j = 0; j < keys[i].bytes.size(); ++j) {
                    keys[i].bytes[j] = static_cast<std::uint8_t>(index >> (8 * j));
                }
            }
            std::sort(keys.begin(), keys.end(), [](const auto &a, const auto &b) { return a.bytes < b.bytes; });
            return keys;
        }

        // Reuse the same topology for circuit sizing, native hashing and constraint generation.
        template<typename Ref, typename Leaf, typename Extension, typename Branch>
        Ref subtree(std::span<const indexed_key> keys, std::size_t depth, const Leaf &leaf, const Extension &extension,
                    const Branch &branch) {
            const auto &first = keys.front();
            if (keys.size() == 1) {
                return leaf(first, depth);
            }
            // In lexicographic order the first and last key determine the common prefix.
            auto split = depth;
            while (first.nibble(split) == keys.back().nibble(split)) {
                ++split;
            }
            if (depth < split) {
                auto child = subtree<Ref>(keys, split, leaf, extension, branch);
                return extension(first, depth, split, child);
            }
            std::array<Ref, 16> children {};
            std::size_t begin = 0;
            while (begin < keys.size()) {
                const auto slot = keys[begin].nibble(depth);
                auto end = begin + 1;
                while (end < keys.size() && keys[end].nibble(depth) == slot) {
                    ++end;
                }
                children[slot] = subtree<Ref>(keys.subspan(begin, end - begin), depth + 1, leaf, extension, branch);
                begin = end;
            }
            return branch(children);
        }

        template<typename Byte, typename Value, typename Hash>
        std::array<Byte, 32> keyed_root(std::span<const indexed_key> keys, std::size_t nibbles,
                                        std::span<const Value> values, Hash hash) {
            std::array<Byte, 32> root {};
            if (values.empty()) {
                return root;
            }
            auto reference = [&](std::vector<Byte> encoded) -> std::vector<Byte> {
                if (encoded.size() < 32) {
                    return encoded;
                }
                const auto digest = hash(std::span<const Byte>(encoded));
                return {digest.begin(), digest.end()};
            };
            const auto ref = subtree<std::vector<Byte>>(
                keys, 0,
                [&](const indexed_key &key, std::size_t begin) {
                    check_leaf_size(values[key.index].size());
                    return reference(encode_path_node<Byte>(0, key, begin, nibbles, values[key.index]));
                },
                [&](const indexed_key &key, std::size_t begin, std::size_t end, const auto &child) {
                    return reference(encode_path_node<Byte>(1, key, begin, end, child));
                },
                [&](const auto &children) { return reference(encode_branch(children)); });
            std::copy(ref.begin(), ref.end(), root.end() - ref.size());
            return root;
        }

        template<typename Byte, typename Hash>
        std::array<Byte, 32> ordered_root(std::span<const std::vector<Byte>> values, Hash hash) {
            return keyed_root<Byte>(ordered_keys(values.size()), 16, values, hash);
        }

        template<typename Visit>
        void visit_hash_sizes(std::span<const std::size_t> lengths, Visit visit) {
            if (lengths.empty()) {
                return;
            }
            const auto keys = ordered_keys(lengths.size());
            auto reference_size = [&](std::size_t encoded) -> std::size_t {
                if (encoded < 32) {
                    return encoded;
                }
                visit(encoded);
                return 32;
            };
            subtree<std::size_t>(
                keys, 0,
                [&](const indexed_key &key, std::size_t begin) {
                    check_leaf_size(lengths[key.index]);
                    return reference_size(1 + 8 + 6 + (16 - begin) / 2 + lengths[key.index]);
                },
                [&](const indexed_key &, std::size_t begin, std::size_t end, std::size_t child) {
                    return reference_size(1 + 8 + 6 + (end - begin) / 2 + child);
                },
                [&](const auto &children) {
                    return reference_size(std::accumulate(children.begin(), children.end(), std::size_t(1 + 8 + 64)));
                });
        }
    }    // namespace nil_trie_detail

    // Values are the canonical SSZ bytes of successive Transaction or Receipt records.
    inline std::array<std::uint8_t, 32> nil_ordered_trie_root(std::span<const std::vector<std::uint8_t>> values) {
        return nil_trie_detail::ordered_root(values, nil_poseidon_hash);
    }
}    // namespace nil::blueprint::bbf
