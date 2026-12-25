#pragma once

#include <algorithm>
#include <concepts>
#include <cstddef>
#include <span>
#include <stdexcept>
#include <utility>

#include <nil/crypto3/container/mpt/authenticated_trie.hpp>
#include <nil/crypto3/container/mpt/ordered_trie.hpp>
#include <nil/crypto3/hash/algorithm/hash.hpp>

namespace nil::crypto3::containers::mpt {
    // Native callers need only the digest and equality checks. An observer can
    // also record the messages and path decisions made during reconstruction.
    struct native_trie_observer {
        void observe_hash(view, const digest &) const {
        }

        void equal(view a, view b) const {
            if (!std::ranges::equal(a, b))
                throw std::invalid_argument("Trie digest mismatch");
        }

        void observe_short_node(view, bool, view, view) const {
        }

        void observe_branch(std::span<const bytes>, view) const {
        }

        void match(view, view, std::size_t) const {
        }
    };

    template<TrieHash Hash, std::size_t MaxNodeBytes, typename Observer = native_trie_observer>
    struct trie_policy {
        using hash_type = Hash;
        [[no_unique_address]] Observer claims;

        trie_policy()
            requires std::default_initializable<Observer>
        = default;

        trie_policy(Observer observer) : claims(std::forward<Observer>(observer)) {
        }

        digest hash(view raw) const {
            const auto result = hash_bytes(raw);
            claims.observe_hash(raw, result);
            return result;
        }

        // Index a sparse witness without adding unreachable nodes to the proof statement.
        digest witness_hash(view raw) const {
            if (raw.empty() || raw.size() > MaxNodeBytes)
                throw std::invalid_argument("Invalid trie witness node size");
            return hash_bytes(raw);
        }

        void equal(view a, view b) const {
            claims.equal(a, b);
        }

        void match(view path, view key, std::size_t n) const {
            claims.match(path, key, n);
        }

    private:
        static digest hash_bytes(view raw) {
            const typename hash_type::digest_type result = crypto3::hash<hash_type>(raw.begin(), raw.end());
            return result;
        }
    };
}    // namespace nil::crypto3::containers::mpt
