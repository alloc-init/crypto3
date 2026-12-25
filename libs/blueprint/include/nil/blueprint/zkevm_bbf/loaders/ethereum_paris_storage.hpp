#pragma once

#include <algorithm>
#include <cstdint>
#include <map>
#include <set>
#include <stdexcept>
#include <utility>

#include <nil/blueprint/zkevm_bbf/loaders/ethereum_authenticated_trie.hpp>

namespace nil::blueprint::bbf::ethereum_paris_detail {
    // One top-level call, one storage address. Discard the journal on REVERT
    // or exceptional halt. Only a successful transaction updates the trie.
    class paris_storage {
        using integer = ethereum_rlp::integer;
        using digest = ethereum_rlp::digest;
        static constexpr std::uint64_t cold_read = 2100, warm_read = 100;
        static constexpr std::uint64_t set_cost = 20000, reset_cost = 5000 - cold_read;
        static constexpr std::uint64_t clear_refund = 4800;

        struct slot {
            integer original, current;
        };
        ethereum_authenticated_trie &trie;
        std::set<digest> warm;
        std::map<digest, slot> journal;
        std::uint64_t restored_refund = 0;

        static digest slot_key(const integer &key) {
            if (key < 0 || (key >> 256) != 0)
                throw std::invalid_argument("Paris storage key exceeds uint256");
            // The secure trie hashes the full 32-byte word, including its leading zeros.
            digest raw {};
            const auto bytes = ethereum_rlp::big_endian(key);
            std::copy_backward(bytes.begin(), bytes.end(), raw.end());
            return raw;
        }

        slot &read(const digest &key) {
            if (auto it = journal.find(key); it != journal.end())
                return it->second;
            const auto encoded = trie.get(key);
            integer original = 0;
            if (!encoded.empty()) {
                original = ethereum_rlp::uint_value(encoded);
                if (original == 0)
                    throw std::invalid_argument("Explicit zero in Ethereum storage trie");
            }
            return journal.emplace(key, slot {original, original}).first->second;
        }

    public:
        explicit paris_storage(ethereum_authenticated_trie &trie, std::set<digest> warm_slots = {}) :
            trie(trie), warm(std::move(warm_slots)) {
        }

        bool load(const integer &key, integer &out, std::uint64_t &gas_left) {
            const auto raw = slot_key(key);
            const auto cost = warm.contains(raw) ? warm_read : cold_read;
            if (gas_left < cost)
                return false;
            out = read(raw).current;
            gas_left -= cost;
            warm.insert(raw);
            return true;
        }

        bool store(const integer &key, const integer &value, std::uint64_t &gas_left) {
            // EIP-2200 checks the stipend before charging the EIP-2929 cold surcharge.
            if (gas_left <= 2300)
                return false;
            if (value < 0 || (value >> 256) != 0)
                throw std::invalid_argument("Paris storage value exceeds uint256");
            const auto raw = slot_key(key);
            auto &[original, current] = read(raw);
            const auto write_cost = original == 0 ? set_cost : reset_cost;
            const auto cost = (warm.contains(raw) ? 0 : cold_read) +
                              (current == original && value != current ? write_cost : warm_read);
            if (gas_left < cost)
                return false;
            gas_left -= cost;
            warm.insert(raw);
            if (value == original && current != original)
                restored_refund += write_cost - warm_read;
            current = value;
            return true;
        }

        // gas_used includes the intrinsic transaction cost. Restoring a dirty
        // slot earns a refund each time. Clearing an originally nonzero slot
        // earns one refund only if it is still clear at the end (EIP-3529).
        std::uint64_t commit(std::uint64_t gas_used) {
            auto refund = restored_refund;
            // Insert before deleting to avoid collapsing a branch merely to split it again.
            for (const auto &[key, entry] : journal)
                if (entry.current != 0 && entry.current != entry.original)
                    trie.set(key, ethereum_rlp::encode_uint(entry.current));
            for (const auto &[key, entry] : journal) {
                if (entry.original != 0 && entry.current == 0) {
                    trie.set(key, {});
                    refund += clear_refund;
                }
            }
            return gas_used - std::min(refund, gas_used / 5);
        }
    };
}    // namespace nil::blueprint::bbf::ethereum_paris_detail
