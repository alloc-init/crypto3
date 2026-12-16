//---------------------------------------------------------------------------//
// Copyright (c) 2026 Alloc Init Labs Inc.
//
// MIT License
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.
//---------------------------------------------------------------------------//

#ifndef CRYPTO3_MERKLE_APPEND_ONLY_TREE_HPP
#define CRYPTO3_MERKLE_APPEND_ONLY_TREE_HPP

#include <algorithm>
#include <bit>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

#include <nil/crypto3/hash/algorithm/hash.hpp>
#include <nil/crypto3/hash/sha2.hpp>

namespace nil {
    namespace crypto3 {
        namespace containers {
            // Adapted from the original append-only Merkle tree implementation.
            // Copyright (c) 2026 [[alloc]init]

            /*!
             * @brief Binary Merkle tree with the hash and inclusion rules of RFC 9162, sections 2.1.1 and 2.1.3.
             *
             * An empty tree hashes the empty string. Leaves hash 0x00 || record and internal nodes hash
             * 0x01 || left || right, with one-byte tags and raw child digests.
             *
             * Each node (level, index) represents 2^level records starting at index * 2^level. Only complete
             * subtrees are stored, so appending preserves all existing nodes. Any prefix root or inclusion path
             * takes O(log n) time and storing the tree takes fewer than 2n digests for n > 0 records.
             *
             * @tparam HashType Byte-oriented Crypto3 hash with a fixed-size byte digest.
             */
            template<typename HashType = hashes::sha2<256>>
            class append_only_merkle_tree {
            public:
                using hash_type = HashType;
                using value_type = typename hash_type::digest_type;
                using size_type = std::uint64_t;
                using path_type = std::vector<value_type>;

                size_type size() const noexcept {
                    return levels_.empty() ? 0 : levels_.front().size();
                }

                /// Append a raw record and return its zero-based position.
                size_type append(std::span<const std::uint8_t> record) {
                    const size_type position = size();
                    try {
                        append_record(position, record, reader(),
                                      [this](std::uint8_t level, size_type, const value_type &node) {
                                          if (level == levels_.size()) {
                                              levels_.emplace_back();
                                          }
                                          levels_[level].push_back(node);
                                      });
                    } catch (...) {
                        truncate(position);
                        throw;
                    }
                    return position;
                }

                value_type root() const {
                    return prefix_root(size(), reader());
                }

                /// Return the root of the first count records, or nullopt if the prefix is unavailable.
                std::optional<value_type> root(size_type count) const {
                    if (count > size()) {
                        return std::nullopt;
                    }
                    return prefix_root(count, reader());
                }

                /// Return the bottom-up sibling hashes for a record in the requested prefix.
                std::optional<path_type> path(size_type position, size_type count) const {
                    if (count > size()) {
                        return std::nullopt;
                    }
                    return inclusion_path(position, count, reader());
                }

                /// Discard the suffix after count records. A count beyond the tip leaves the tree unchanged.
                bool truncate(size_type count) noexcept {
                    if (count > size()) {
                        return false;
                    }
                    levels_.resize(std::bit_width(count));
                    for (auto &level : levels_) {
                        level.resize(count);
                        count >>= 1;
                    }
                    return true;
                }

                /*!
                 * @brief Emit completed nodes for an external store, starting at the leaf.
                 *
                 * count is the number of records before the append. read(level, index) returns a digest and
                 * write(level, index, digest) saves one. The caller must commit or discard all writes together.
                 */
                template<typename ReadNode, typename WriteNode>
                static void append_record(size_type count, std::span<const std::uint8_t> record, ReadNode &&read,
                                          WriteNode &&write) {
                    if (count == std::numeric_limits<size_type>::max()) {
                        throw std::length_error("Merkle tree size overflow");
                    }

                    value_type node = hash_leaf(record);
                    size_type index = count;
                    std::uint8_t level = 0;
                    while (index & 1) {
                        // Read the left sibling before replacing the latest node at this level.
                        const value_type left = read(level, index - 1);
                        write(level, index, std::as_const(node));
                        node = hash_children(left, node);
                        index >>= 1;
                        ++level;
                    }
                    write(level, index, std::as_const(node));
                }

                /// Compute a prefix root from completed subtrees in an external store.
                template<typename ReadNode>
                static value_type prefix_root(size_type count, ReadNode &&read) {
                    if (count == 0) {
                        static const value_type empty_root =
                            accumulators::extract::hash<hash_type>(accumulator_set<hash_type> {});
                        return empty_root;
                    }
                    return subtree_root(0, count, read);
                }

                /// Collect siblings from an external store, or return nullopt for a position outside the prefix.
                template<typename ReadNode>
                static std::optional<path_type> inclusion_path(size_type position, size_type count, ReadNode &&read) {
                    if (position >= count) {
                        return std::nullopt;
                    }
                    path_type path;
                    path.reserve(std::bit_width(count - 1));
                    size_type first = 0;
                    while (count > 1) {
                        // The left child spans the largest power of two strictly smaller than count.
                        const size_type left = std::bit_floor(count - 1);
                        if (position < first + left) {
                            path.push_back(subtree_root(first + left, count - left, read));
                            count = left;
                        } else {
                            path.push_back(subtree_root(first, left, read));
                            first += left;
                            count -= left;
                        }
                    }
                    std::reverse(path.begin(), path.end());
                    return path;
                }

                /// Check the exact path against a count and root taken from the same trusted checkpoint.
                static bool verify_inclusion(std::span<const std::uint8_t> record, size_type position, size_type count,
                                             std::span<const value_type> path, const value_type &root) {
                    if (position >= count) {
                        return false;
                    }
                    value_type node = hash_leaf(record);
                    for (size_type last = count - 1; last != 0; last >>= 1, position >>= 1) {
                        // An unpaired rightmost subtree rises one level without consuming a sibling.
                        if (position == last && !(position & 1)) {
                            continue;
                        }
                        if (path.empty()) {
                            return false;
                        }
                        node = (position & 1) ? hash_children(path.front(), node) : hash_children(node, path.front());
                        path = path.subspan(1);
                    }
                    return path.empty() && node == root;
                }

            private:
                std::vector<std::vector<value_type>> levels_;

                auto reader() const {
                    return [this](std::uint8_t level, size_type index) { return levels_[level][index]; };
                }

                static value_type hash_leaf(std::span<const std::uint8_t> record) {
                    accumulator_set<hash_type> acc;
                    crypto3::hash<hash_type>(std::uint8_t {0x00}, acc);
                    crypto3::hash<hash_type>(record.begin(), record.end(), acc);
                    return accumulators::extract::hash<hash_type>(acc);
                }

                static value_type hash_children(const value_type &left, const value_type &right) {
                    accumulator_set<hash_type> acc;
                    crypto3::hash<hash_type>(std::uint8_t {0x01}, acc);
                    crypto3::hash<hash_type>(left, acc);
                    crypto3::hash<hash_type>(right, acc);
                    return accumulators::extract::hash<hash_type>(acc);
                }

                template<typename ReadNode>
                static value_type subtree_root(size_type first, size_type count, ReadNode &read) {
                    const size_type width = std::bit_floor(count);
                    const auto level = static_cast<std::uint8_t>(std::countr_zero(width));
                    const value_type left = read(level, first >> level);
                    if (width == count) {
                        return left;
                    }
                    return hash_children(left, subtree_root(first + width, count - width, read));
                }
            };
        }    // namespace containers
    }    // namespace crypto3
}    // namespace nil

#endif    // CRYPTO3_MERKLE_APPEND_ONLY_TREE_HPP
