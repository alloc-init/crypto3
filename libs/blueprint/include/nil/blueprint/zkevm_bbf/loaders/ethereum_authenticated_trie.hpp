#pragma once

#include <bit>
#include <map>
#include <memory>
#include <optional>
#include <ostream>
#include <string>

#include <nil/blueprint/zkevm_bbf/loaders/ethereum_l1_state.hpp>

namespace nil::blueprint::bbf {
    // All callers share this table. Its serialized order depends only on the digest,
    // so public wiring is independent of the order in which the proofs were loaded.
    class ethereum_keccak_claims {
        std::map<ethereum_rlp::digest, ethereum_rlp::bytes> messages;
        std::vector<std::pair<ethereum_rlp::bytes, ethereum_rlp::bytes>> wires;

        static void hex(std::ostream &out, ethereum_rlp::view data) {
            constexpr char digits[] = "0123456789abcdef";
            for (auto b : data)
                out << digits[b >> 4] << digits[b & 15];
        }

    public:
        // The two independently addressed sides are re-derived by the verifier.
        // Each nonempty pair is a copy gate between packed public inputs. Keep
        // repeated values: different sibling positions are different wires.
        void equal(ethereum_rlp::view a, ethereum_rlp::view b) {
            if (!std::ranges::equal(a, b))
                throw std::invalid_argument("Ethereum trie public wire mismatch");
            if (!a.empty())
                wires.emplace_back(ethereum_rlp::bytes(a.begin(), a.end()), ethereum_rlp::bytes(b.begin(), b.end()));
        }
        void write_equalities(std::ostream &out) const {
            for (const auto &[a, b] : wires) {
                hex(out, a);
                out << ' ';
                hex(out, b);
                out << '\n';
            }
            if (!out)
                throw std::runtime_error("Could not write Ethereum trie equalities");
        }
        ethereum_rlp::digest hash(ethereum_rlp::view message) {
            const auto digest = ethereum_rlp::keccak(message);
            auto it = messages.find(digest);
            if (it == messages.end())
                messages.emplace(digest, ethereum_rlp::bytes(message.begin(), message.end()));
            else if (!std::ranges::equal(it->second, message))
                throw std::invalid_argument("Ambiguous Ethereum Keccak claim");
            return digest;
        }
        void write(std::ostream &out) const {
            for (const auto &[digest, message] : messages) {
                hex(out, digest);
                out << ' ';
                hex(out, message);
                out << '\n';
            }
            if (!out)
                throw std::runtime_error("Could not write Ethereum Keccak claims");
        }
    };

    // An Ethereum secure hexary trie with a sparse witness. Nodes are indexed by
    // digest, but only nodes reached from the authenticated root may be read. The
    // same recorded Keccak relation is used for original and reconstructed nodes.
    class ethereum_authenticated_trie {
        using bytes = ethereum_rlp::bytes;
        using view = ethereum_rlp::view;
        using digest = ethereum_rlp::digest;
        // Account and storage tries share an append-only, content-addressed node
        // store. A later call can open a root produced earlier in the block.
        std::shared_ptr<std::map<digest, bytes>> nodes = std::make_shared<std::map<digest, bytes>>();
        ethereum_keccak_claims &claims;
        digest root_hash, empty_root;
        static inline const bytes empty = {0x80};

        static bytes copy(view v) {
            return {v.begin(), v.end()};
        }

        bytes path(view key) {
            const auto secure = claims.hash(key);
            bytes nibbles;
            nibbles.reserve(64);
            for (auto b : secure) {
                nibbles.push_back(b >> 4);
                nibbles.push_back(b & 15);
            }
            return nibbles;
        }
        // References inside a node are either a short embedded RLP list, a
        // Keccak digest encoded as an RLP string, or the empty RLP string.
        bytes open(view reference) {
            const auto ref = ethereum_rlp::exact(reference);
            if (ref.list) {
                if (reference.size() >= 32)
                    throw std::invalid_argument("Oversized embedded Ethereum trie node");
                return copy(reference);
            }
            if (ref.payload.empty())
                return empty;
            const auto hash = ethereum_state_detail::as_digest(ref.payload);
            const auto &node = require_node(hash);
            if (node.size() < 32)
                throw std::invalid_argument("Unnecessarily hashed short Ethereum trie node");
            return node;
        }
        const bytes &require_node(const digest &hash) {
            auto it = nodes->find(hash);
            if (it == nodes->end())
                throw std::invalid_argument("Missing authenticated Ethereum trie node");
            claims.equal(hash, claims.hash(it->second));
            return it->second;
        }
        bytes seal(const bytes &node) {
            if (node.size() < 32)
                return node;
            const auto digest = claims.hash(node);
            nodes->emplace(digest, node);
            return ethereum_rlp::encode_bytes(digest);
        }
        static std::pair<bool, bytes> unpack(view encoded) {
            auto compact = ethereum_rlp::string_value(encoded);
            if (compact.empty() || compact[0] >> 4 > 3 || (!(compact[0] & 16) && (compact[0] & 15)))
                throw std::invalid_argument("Invalid Ethereum compact trie key");
            bytes nibbles;
            if (compact[0] & 16)
                nibbles.push_back(compact[0] & 15);
            for (auto b : compact.subspan(1)) {
                nibbles.push_back(b >> 4);
                nibbles.push_back(b & 15);
            }
            const bool leaf = compact[0] & 32;
            if (!leaf && nibbles.empty())
                throw std::invalid_argument("Empty Ethereum trie extension");
            return {leaf, nibbles};
        }
        bytes short_node(view key, const bytes &entry, bool leaf) {
            bytes packed(1 + key.size() / 2);
            const bool odd = key.size() & 1;
            packed[0] = (leaf ? 0x20 : 0) + (odd ? 0x10 + key[0] : 0);
            for (std::size_t i = odd; i < key.size(); i += 2)
                packed[1 + (i - odd) / 2] = 16 * key[i] + key[i + 1];
            const auto node = ethereum_rlp::encode_list({ethereum_rlp::encode_bytes(packed), entry});
            const auto fields = ethereum_rlp::split_list(node);
            const auto [encoded_leaf, nibbles] = unpack(fields[0]);
            claims.equal(bytes {static_cast<std::uint8_t>(leaf)}, bytes {static_cast<std::uint8_t>(encoded_leaf)});
            claims.equal(key, nibbles);        // key suffix from secure address or a retained old short node
            claims.equal(entry, fields[1]);    // old value, executed new value, or computed child hash
            return node;
        }
        static std::size_t common(view a, view b) {
            return std::mismatch(a.begin(), a.end(), b.begin(), b.end()).first - a.begin();
        }
        static void check_branch(const std::vector<view> &f) {
            if (f.size() != 17 || !std::ranges::equal(f.back(), empty))
                throw std::invalid_argument("Invalid Ethereum secure trie branch");
        }

        bytes branch(const std::vector<bytes> &children) {
            const auto encoded = ethereum_rlp::encode_list(children);
            const auto fields = ethereum_rlp::split_list(encoded);
            for (std::size_t i = 0; i < fields.size(); ++i)
                claims.equal(fields[i], children[i]);
            return encoded;
        }
        void match_or_diverge(view compact, view secure, std::size_t n) {
            claims.equal(compact.first(n), secure.first(n));
            if (n == compact.size())
                return;
            // A nonmembership leaf must diverge. Specialize a differing bit at
            // this (verifier-selected) nibble, binding opposite constants.
            const auto mask = compact[n] ^ secure[n];
            if (!mask)
                throw std::invalid_argument("Ethereum trie divergence has no differing bit");
            const auto bit = std::countr_zero(static_cast<unsigned>(mask));
            const auto a = static_cast<std::uint8_t>((compact[n] >> bit) & 1);
            const auto b = static_cast<std::uint8_t>((secure[n] >> bit) & 1);
            claims.equal(bytes {a}, bytes {static_cast<std::uint8_t>(1 - b)});
        }

        bytes read(const bytes &node, view key) {
            if (node == empty)
                return {};
            const auto fields = ethereum_rlp::split_list(node);
            if (fields.size() == 2) {
                const auto [leaf, prefix] = unpack(fields[0]);
                if (leaf ? prefix.size() != key.size() : prefix.size() >= key.size())
                    throw std::invalid_argument("Ethereum trie path has the wrong depth");
                const auto shared = common(prefix, key);
                match_or_diverge(prefix, key, shared);
                if (shared != prefix.size())
                    return {};
                if (leaf) {
                    const auto value = ethereum_rlp::string_value(fields[1]);
                    if (value.empty())
                        throw std::invalid_argument("Empty value in Ethereum trie leaf");
                    return copy(value);
                }
                return read(open(fields[1]), key.subspan(prefix.size()));
            }
            check_branch(fields);
            if (key.empty())
                throw std::invalid_argument("Ethereum branch exceeds secure key");
            return read(open(fields[key.front()]), key.subspan(1));
        }

        // Prepend an extension to a known child, merging adjacent short nodes.
        bytes prepend(view prefix, const bytes &child) {
            if (prefix.empty() || child == empty)
                return child;
            const auto fields = ethereum_rlp::split_list(child);
            if (fields.size() == 2) {
                auto [leaf, suffix] = unpack(fields[0]);
                bytes joined(prefix.begin(), prefix.end());
                joined.insert(joined.end(), suffix.begin(), suffix.end());
                return short_node(joined, copy(fields[1]), leaf);
            }
            check_branch(fields);
            return short_node(prefix, seal(child), false);
        }

        bytes update(const bytes &node, view key, view value) {
            if (node == empty)
                return value.empty() ? empty : short_node(key, ethereum_rlp::encode_bytes(value), true);
            const auto fields = ethereum_rlp::split_list(node);
            if (fields.size() == 2) {
                const auto [leaf, prefix] = unpack(fields[0]);
                if (leaf ? prefix.size() != key.size() : prefix.size() >= key.size())
                    throw std::invalid_argument("Invalid short Ethereum secure trie node");
                const auto shared = common(prefix, key);
                match_or_diverge(prefix, key, shared);
                if (shared == prefix.size()) {
                    if (leaf)
                        return value.empty() ? empty : short_node(key, ethereum_rlp::encode_bytes(value), true);
                    return prepend(prefix, update(open(fields[1]), key.subspan(shared), value));
                }
                if (value.empty())
                    return node;    // An authenticated non-membership proof.
                std::vector<bytes> children(17, empty);
                const auto suffix = view(prefix).subspan(shared + 1);
                // The old extension's child stays opaque when the shared path ends
                // immediately before it. Every other child is canonicalized by seal().
                children[prefix[shared]] =
                    !leaf && suffix.empty() ? copy(fields[1]) : seal(short_node(suffix, copy(fields[1]), leaf));
                children[key[shared]] =
                    seal(short_node(key.subspan(shared + 1), ethereum_rlp::encode_bytes(value), true));
                return prepend(key.first(shared), branch(children));
            }
            check_branch(fields);
            if (key.empty())
                throw std::invalid_argument("Ethereum branch exceeds secure key");
            std::vector<bytes> children;
            for (auto f : fields)
                children.push_back(copy(f));
            const auto index = key.front();
            children[index] = seal(update(open(fields[index]), key.subspan(1), value));
            std::size_t count = 0, last = 0;
            for (std::size_t i = 0; i < 16; ++i)
                if (children[i] != empty) {
                    ++count;
                    last = i;
                }
            if (count > 1)
                return branch(children);
            if (!count)
                return empty;
            // Collapsing a branch after deletion may need one extra sibling preimage.
            bytes nibble {static_cast<std::uint8_t>(last)};
            return prepend(nibble, open(children[last]));
        }

    public:
        ethereum_authenticated_trie(const digest &root, const std::vector<bytes> &witness,
                                    ethereum_keccak_claims &claims) :
            claims(claims), root_hash(root), empty_root(claims.hash(empty)) {
            for (const auto &node : witness) {
                if (node.size() > 532 || node.empty())
                    throw std::invalid_argument("Invalid Ethereum trie node size");
                nodes->emplace(ethereum_rlp::keccak(node), node);
            }
        }
        const digest &root() const {
            return root_hash;
        }
        ethereum_authenticated_trie storage_trie(const digest &storage_root) const {
            auto storage = *this;
            storage.root_hash = storage_root;
            return storage;
        }
        bytes get(view raw_key) {
            const auto key = path(raw_key);
            return root_hash == empty_root ? bytes {} : read(require_node(root_hash), key);
        }
        void set(view raw_key, view raw_value) {
            const auto key = path(raw_key);
            const auto node = update(root_hash == empty_root ? empty : require_node(root_hash), key, raw_value);
            root_hash = claims.hash(node);
            nodes->emplace(root_hash, node);
        }
    };

    // Reconstruct both levels from parent openings. The circuit that checks EVM
    // and settlement must consume these exact old/new slot and account values.
    inline std::array<ethereum_l1_account_change, 3> authenticate_ethereum_storage_call_state(
        const ethereum_rlp::digest &parent_root, const ethereum_rlp::digest &child_root,
        const std::array<ethereum_l1_address, 3> &addresses, const std::array<ethereum_account_proof, 3> &before_paths,
        const std::array<ethereum_rlp::bytes, 3> &after_accounts, ethereum_rlp::view code,
        const ethereum_rlp::digest &slot, const ethereum_rlp::integer &old_value,
        const ethereum_rlp::integer &new_value, const ethereum_account_proof &storage_path,
        ethereum_keccak_claims &claims) {
        using namespace ethereum_rlp;
        if (addresses[0] == addresses[1] || addresses[0] == addresses[2] || addresses[1] == addresses[2])
            throw std::invalid_argument("Storage call requires distinct sender, contract and beneficiary");
        if (old_value < 0 || (old_value >> 256) != 0 || new_value < 0 || (new_value >> 256) != 0)
            throw std::invalid_argument("Storage value exceeds Ethereum uint256");
        ethereum_account_proof nodes;
        for (const auto &path : before_paths) {
            if (path.size() > 65)
                throw std::invalid_argument("Invalid Ethereum account proof length");
            nodes.insert(nodes.end(), path.begin(), path.end());
        }
        if (storage_path.size() > 66)
            throw std::invalid_argument("Invalid Ethereum storage proof length");
        const auto empty_code = claims.hash({});
        const auto executed_code = claims.hash(code);
        if (executed_code == empty_code)
            throw std::invalid_argument("Storage call requires executable code");
        ethereum_authenticated_trie accounts(parent_root, nodes, claims);
        std::array<ethereum_l1_account_change, 3> changes;
        for (std::size_t i = 0; i < changes.size(); ++i) {
            auto before = ethereum_state_detail::account(accounts.get(addresses[i]), empty_code);
            auto after = ethereum_state_detail::account(after_accounts[i], empty_code);
            claims.equal(before.code_hash, after.code_hash);
            if (i != 0)
                claims.equal(encode_uint(before.nonce), encode_uint(after.nonce));
            if (i != 1)
                claims.equal(before.storage_root, after.storage_root);
            if (i == 0)
                claims.equal(before.code_hash, empty_code);
            if (i == 1)
                claims.equal(before.code_hash, executed_code);
            changes[i] = {addresses[i], before, after};
        }
        auto encoded_slot = [](const integer &value) { return value == 0 ? bytes {} : encode_uint(value); };
        ethereum_authenticated_trie storage(changes[1].before.storage_root, storage_path, claims);
        claims.equal(encode_bytes(storage.get(slot)), encode_bytes(encoded_slot(old_value)));
        storage.set(slot, encoded_slot(new_value));
        claims.equal(storage.root(), changes[1].after.storage_root);
        for (std::size_t i = 0; i < changes.size(); ++i)
            accounts.set(addresses[i], after_accounts[i]);
        claims.equal(accounts.root(), child_root);
        return changes;
    }
}    // namespace nil::blueprint::bbf
