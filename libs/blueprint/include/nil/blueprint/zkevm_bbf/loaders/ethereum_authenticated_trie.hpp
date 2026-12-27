#pragma once

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <map>
#include <ostream>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

#include <nil/blueprint/zkevm_bbf/loaders/ethereum_l1_state.hpp>
#include <nil/blueprint/zkevm_bbf/types/ethereum_hash.hpp>
#include <nil/blueprint/zkevm_bbf/types/mpt_policies.hpp>

namespace nil::blueprint::bbf {
    // All callers share this table. Its serialized order depends only on the digest,
    // so public wiring is independent of the order in which the proofs were loaded.
    class ethereum_keccak_claims {
        using bytes = ethereum_rlp::bytes;
        using view = ethereum_rlp::view;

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
        void observe_hash(view message, const mpt::digest &digest) {
            auto it = messages.find(digest);
            if (it == messages.end())
                messages.emplace(digest, ethereum_rlp::bytes(message.begin(), message.end()));
            else if (!std::ranges::equal(it->second, message))
                throw std::invalid_argument("Ambiguous Ethereum Keccak claim");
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

        void observe_short_node(view key, bool leaf, view entry, view encoded) {
            const auto fields = ethereum_rlp::split_list(encoded);
            const auto [encoded_leaf, nibbles] = ethereum_rlp::unpack_hex_prefix(ethereum_rlp::string_value(fields[0]));
            equal(bytes {static_cast<std::uint8_t>(leaf)}, bytes {static_cast<std::uint8_t>(encoded_leaf)});
            equal(key, nibbles);        // Key suffix from the secure address or a retained old short node.
            equal(entry, fields[1]);    // Old value, executed new value, or computed child hash.
        }

        void observe_branch(std::span<const bytes> entries, view encoded) {
            const auto fields = ethereum_rlp::split_list(encoded);
            for (std::size_t i = 0; i < fields.size(); ++i)
                equal(fields[i], entries[i]);
        }

        void match(view compact, view secure, std::size_t n) {
            equal(compact.first(n), secure.first(n));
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
            equal(bytes {a}, bytes {static_cast<std::uint8_t>(1 - b)});
        }
    };

    using ethereum_state_trie_policy = mpt::ethereum_state_trie_policy<ethereum_keccak, ethereum_keccak_claims &>;
    using ethereum_authenticated_trie = mpt::authenticated_trie<ethereum_state_trie_policy>;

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
        const auto &empty_code = ethereum_empty_code_hash;
        const digest executed_code = crypto3::hash<ethereum_keccak>(code.begin(), code.end());
        claims.observe_hash({}, empty_code);
        claims.observe_hash(code, executed_code);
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
