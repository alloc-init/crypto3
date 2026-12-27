#pragma once

#include <algorithm>
#include <array>
#include <concepts>
#include <cstddef>
#include <span>
#include <stdexcept>
#include <vector>

#include <nil/crypto3/container/mpt/common.hpp>

namespace nil {
    namespace crypto3 {
        namespace containers {
            namespace mpt {
                // Build a hexary Patricia trie over prefix-free byte keys. The key policy maps
                // indices to keys. The node policy encodes leaves by their original index,
                // constructs parents from child references and commits the root.
                template<typename KeyPolicy, typename NodePolicy>
                auto ordered_root(std::size_t count, KeyPolicy key_for_index, NodePolicy &&nodes) {
                    if (count == 0)
                        return nodes.empty_root();

                    struct entry {
                        bytes key;
                        std::size_t index;
                    };
                    std::vector<entry> entries;
                    entries.reserve(count);
                    for (std::size_t i = 0; i < count; ++i)
                        entries.push_back({nibbles(key_for_index(i)), i});
                    std::ranges::sort(entries, {}, &entry::key);
                    // Validate before invoking the node policy. Branches have no terminal value.
                    for (std::size_t i = 1; i < count; ++i) {
                        if (common_prefix(entries[i - 1].key, entries[i].key) == entries[i - 1].key.size())
                            throw std::invalid_argument("Ordered trie keys must be distinct and prefix-free");
                    }

                    using encoding = decltype(nodes.leaf(view {}, std::size_t {}));
                    auto subtree = [&](auto &recurse, std::span<const entry> items, std::size_t depth) -> encoding {
                        const auto first = view(items.front().key).subspan(depth);
                        if (items.size() == 1)
                            return nodes.leaf(first, items.front().index);
                        // The first and last sorted keys determine the common prefix.
                        const auto last = view(items.back().key).subspan(depth);
                        const auto prefix = common_prefix(first, last);
                        if (prefix != 0)
                            return nodes.extension(first.first(prefix),
                                                   nodes.reference(recurse(recurse, items, depth + prefix)));

                        std::array<encoding, 16> children {};
                        while (!items.empty()) {
                            const auto slot = items.front().key[depth];
                            std::size_t end = 1;
                            while (end < items.size() && items[end].key[depth] == slot)
                                ++end;
                            // Emit each child reference before visiting its next sibling.
                            // Visitors that stream hash inputs depend on this order.
                            children[slot] = nodes.reference(recurse(recurse, items.first(end), depth + 1));
                            items = items.subspan(end);
                        }
                        return nodes.branch(children);
                    };
                    return nodes.root(subtree(subtree, entries, 0));
                }

                // One builder for native records, circuit cells and fixed-width child hashes.
                template<typename Policy>
                concept OrderedTriePolicy =
                    requires(const Policy &policy, view path, std::span<const typename Policy::byte_type> value,
                             const std::array<std::vector<typename Policy::byte_type>, 16> &children) {
                        { Policy::ordered_key(std::size_t {}) } -> std::convertible_to<view>;
                        {
                            policy.ordered_root(value)
                        } -> std::same_as<std::array<typename Policy::byte_type, inline_limit>>;
                        {
                            policy.ordered_short_node(path, value, true)
                        } -> std::same_as<std::vector<typename Policy::byte_type>>;
                        { policy.ordered_branch(children) } -> std::same_as<std::vector<typename Policy::byte_type>>;
                        { policy.hash(value) } -> std::same_as<std::array<typename Policy::byte_type, inline_limit>>;
                        { policy.empty_root() } -> std::same_as<std::array<typename Policy::byte_type, inline_limit>>;
                    };

                template<OrderedTriePolicy Policy, typename Value = std::vector<typename Policy::byte_type>>
                struct ordered_nodes {
                    using Byte = typename Policy::byte_type;
                    using encoded = std::vector<Byte>;
                    using root_type = std::array<Byte, inline_limit>;
                    std::span<const Value> records;
                    const Policy &policy;

                    encoded leaf(view path, std::size_t index) const {
                        return policy.ordered_short_node(path, records[index], true);
                    }

                    encoded extension(view path, const encoded &child) const {
                        return policy.ordered_short_node(path, child, false);
                    }

                    encoded branch(const std::array<encoded, 16> &children) const {
                        return policy.ordered_branch(children);
                    }

                    encoded reference(encoded node) const {
                        if (node.size() < inline_limit)
                            return node;
                        const auto hash = policy.hash(node);
                        return {hash.begin(), hash.end()};
                    }

                    root_type empty_root() const {
                        return policy.empty_root();
                    }

                    root_type root(const encoded &node) const {
                        return policy.ordered_root(node);
                    }
                };

                template<OrderedTriePolicy Policy>
                auto ordered_trie_root(std::span<const std::vector<typename Policy::byte_type>> records,
                                       const Policy &policy = {}) {
                    return ordered_root(records.size(), Policy::ordered_key, ordered_nodes<Policy> {records, policy});
                }
            }    // namespace mpt
        }    // namespace containers
    }    // namespace crypto3
}    // namespace nil
