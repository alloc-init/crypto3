#pragma once

#include <algorithm>
#include <array>
#include <concepts>
#include <cstddef>
#include <map>
#include <memory>
#include <stdexcept>
#include <utility>
#include <vector>

#include <nil/crypto3/container/mpt/common.hpp>
#include <nil/crypto3/detail/type_traits.hpp>

namespace nil {
    namespace crypto3 {
        namespace containers {
            namespace mpt {
                template<typename Hash>
                concept TrieHash = crypto3::detail::is_hash<Hash>::value && Hash::digest_bits == 8 * inline_limit &&
                                   std::convertible_to<typename Hash::digest_type, digest>;

                template<typename Policy>
                concept StateTriePolicy =
                    TrieHash<typename Policy::hash_type> &&
                    requires(const Policy &policy, view raw, const std::array<bytes, 16> &children) {
                        { Policy::missing_node } -> std::convertible_to<const char *>;
                        { policy.key(raw) } -> std::same_as<bytes>;
                        { policy.empty_root() } -> std::same_as<digest>;
                        { policy.hash(raw) } -> std::same_as<digest>;
                        { policy.witness_hash(raw) } -> std::same_as<digest>;
                        { policy.decode(raw) } -> std::same_as<node>;
                        { policy.short_node(raw, raw, true) } -> std::same_as<bytes>;
                        { policy.branch(children) } -> std::same_as<bytes>;
                        policy.equal(raw, raw);
                        policy.match(raw, raw, std::size_t {});
                    };

                // Sparse Patricia trie for fixed-width keys. The policy supplies key derivation,
                // node encodings, commitments and any observers for hash and path comparisons.
                // Missing witness data is an error. Only a committed empty child or divergent path
                // establishes absence in a nonempty trie.
                template<StateTriePolicy Policy>
                class authenticated_trie {
                public:
                    using policy_type = Policy;
                    using hash_type = typename policy_type::hash_type;
                    using digest_type = digest;
                    using node_type = node;
                    using key_type = bytes;
                    using mapped_type = bytes;
                    using proof_type = std::vector<bytes>;
                    static constexpr std::size_t arity = 16;

                private:
                    // Multiple roots can share an append-only witness store.
                    using store = std::map<digest, bytes>;
                    std::shared_ptr<store> nodes = std::make_shared<store>();
                    Policy policy;
                    digest root_hash, empty_root;

                    const bytes &require_node(const digest &hash) const {
                        const auto it = nodes->find(hash);
                        if (it == nodes->end())
                            throw std::invalid_argument(Policy::missing_node);
                        policy.equal(hash, policy.hash(it->second));
                        return it->second;
                    }

                    bytes open(const bytes &reference) const {
                        if (reference.size() < inline_limit)
                            return reference;
                        digest hash;
                        if (reference.size() != hash.size())
                            throw std::invalid_argument("Invalid trie child reference");
                        std::copy(reference.begin(), reference.end(), hash.begin());
                        const auto &encoded = require_node(hash);
                        if (encoded.size() < inline_limit)
                            throw std::invalid_argument("Noncanonical hashed short trie child");
                        return encoded;
                    }

                    bytes seal(bytes encoded) {
                        if (encoded.size() < inline_limit)
                            return encoded;
                        const auto hash = policy.hash(encoded);
                        nodes->try_emplace(hash, std::move(encoded));
                        return {hash.begin(), hash.end()};
                    }

                    node decode(view encoded, std::size_t remaining, bool expect_branch = false) const {
                        auto current = policy.decode(encoded);
                        if (current.type == node_kind::branch) {
                            if (!remaining ||
                                std::ranges::count_if(current.children, [](const auto &c) { return !c.empty(); }) < 2)
                                throw std::invalid_argument("Invalid state trie branch");
                        } else {
                            const auto n = current.path.size();
                            if (expect_branch || current.payload.empty() ||
                                (current.type == node_kind::leaf ? n != remaining : n == 0 || n >= remaining))
                                throw std::invalid_argument("Invalid state trie short node");
                        }
                        return current;
                    }

                    std::size_t match(view path, view key) const {
                        const auto shared = common_prefix(path, key);
                        policy.match(path, key, shared);
                        return shared;
                    }

                    // When deletion leaves one child, fold its path into the parent.
                    bytes prepend(view prefix, bytes child, std::size_t remaining) {
                        if (prefix.empty() || child.empty())
                            return child;
                        const auto next = decode(child, remaining);
                        if (next.type == node_kind::branch)
                            return policy.short_node(prefix, seal(std::move(child)), false);
                        bytes joined(prefix.begin(), prefix.end());
                        joined.insert(joined.end(), next.path.begin(), next.path.end());
                        return policy.short_node(joined, next.payload, next.type == node_kind::leaf);
                    }

                    bytes update(const bytes &encoded, view key, view value, bool expect_branch = false) {
                        if (encoded.empty())
                            return value.empty() ? bytes {} : policy.short_node(key, value, true);
                        auto current = decode(encoded, key.size(), expect_branch);
                        if (current.type != node_kind::branch) {
                            const bool leaf = current.type == node_kind::leaf;
                            const view prefix = current.path;
                            const auto shared = match(prefix, key);
                            if (shared == prefix.size()) {
                                if (leaf)
                                    return value.empty() ? bytes {} : policy.short_node(key, value, true);
                                const auto suffix = key.subspan(shared);
                                return prepend(prefix, update(open(current.payload), suffix, value, true),
                                               suffix.size());
                            }
                            if (value.empty())
                                return encoded;
                            // Split a divergent path. An extension ending at the split already contains
                            // the required reference, so the untouched subtree can remain unopened.
                            const auto suffix = prefix.subspan(shared + 1);
                            std::array<bytes, 16> children {};
                            children.at(prefix[shared]) = !leaf && suffix.empty() ?
                                                              std::move(current.payload) :
                                                              seal(policy.short_node(suffix, current.payload, leaf));
                            children.at(key[shared]) = seal(policy.short_node(key.subspan(shared + 1), value, true));
                            return prepend(key.first(shared), policy.branch(children), key.size() - shared);
                        }

                        auto &children = current.children;
                        auto &selected = children.at(key.front());
                        selected = seal(update(open(selected), key.subspan(1), value));
                        std::size_t count = 0, last = 0;
                        for (std::size_t i = 0; i < children.size(); ++i) {
                            if (!children[i].empty()) {
                                ++count;
                                last = i;
                            }
                        }
                        if (count > 1)
                            return policy.branch(children);
                        if (count == 0)
                            return {};
                        // Collapsing the branch may require a sibling outside the original path.
                        return prepend(bytes {static_cast<std::uint8_t>(last)}, open(children[last]), key.size() - 1);
                    }

                public:
                    authenticated_trie(const digest &root, const proof_type &witness, Policy policy = {}) :
                        policy(std::move(policy)), root_hash(root), empty_root(this->policy.empty_root()) {
                        for (const auto &encoded : witness)
                            nodes->try_emplace(this->policy.witness_hash(encoded), encoded);
                    }

                    const digest &root() const {
                        return root_hash;
                    }

                    authenticated_trie with_root(const digest &root) const {
                        auto copy = *this;
                        copy.root_hash = root;
                        return copy;
                    }

                    bytes get(view raw_key, proof_type *proof = nullptr) const {
                        const auto path = policy.key(raw_key);
                        view key = path;
                        if (proof)
                            proof->clear();
                        if (root_hash == empty_root)
                            return {};
                        auto encoded = require_node(root_hash);
                        bool expect_branch = false;
                        while (!encoded.empty()) {
                            auto current = decode(encoded, key.size(), expect_branch);
                            if (proof)
                                proof->push_back(std::move(encoded));
                            if (current.type == node_kind::branch) {
                                encoded = open(current.children.at(key.front()));
                                key = key.subspan(1);
                                expect_branch = false;
                            } else {
                                if (match(current.path, key) != current.path.size())
                                    return {};
                                if (current.type == node_kind::leaf)
                                    return std::move(current.payload);
                                encoded = open(current.payload);
                                key = key.subspan(current.path.size());
                                expect_branch = true;
                            }
                        }
                        return {};
                    }

                    // Include embedded children, in root-to-terminal order, even for an absence proof.
                    proof_type prove(view raw_key) const {
                        proof_type path;
                        get(raw_key, &path);
                        return path;
                    }

                    // An empty byte string deletes a key. An encoded zero is a nonempty value.
                    void set(view raw_key, view raw_value) {
                        const auto path = policy.key(raw_key);
                        auto encoded =
                            update(root_hash == empty_root ? bytes {} : require_node(root_hash), path, raw_value);
                        if (encoded.empty()) {
                            root_hash = empty_root;
                            return;
                        }
                        const auto hash = policy.hash(encoded);
                        nodes->try_emplace(hash, std::move(encoded));
                        root_hash = hash;
                    }
                };
            }    // namespace mpt
        }    // namespace containers
    }    // namespace crypto3
}    // namespace nil
