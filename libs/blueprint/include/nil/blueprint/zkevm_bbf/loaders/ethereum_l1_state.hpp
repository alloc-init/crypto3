#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <optional>
#include <utility>
#include <vector>

#include <nil/blueprint/zkevm_bbf/types/ethereum_rlp.hpp>

namespace nil::blueprint::bbf {
    using ethereum_l1_address = std::array<std::uint8_t, 20>;
    using ethereum_account_proof = std::vector<ethereum_rlp::bytes>;    // Root to leaf, inclusive.

    struct ethereum_l1_account_fields {
        std::uint64_t nonce;
        boost::multiprecision::cpp_int balance;
        ethereum_rlp::digest storage_root, code_hash;
    };

    struct ethereum_l1_account_change {
        ethereum_l1_address address;
        ethereum_l1_account_fields before, after;
    };

    namespace ethereum_state_detail {
        using ethereum_rlp::digest;
        using ethereum_rlp::view;
        using secure_key = std::array<std::uint8_t, 64>;    // Keccak(address), one nibble per element.

        inline secure_key key_for(const ethereum_l1_address &address) {
            const auto hash = ethereum_rlp::keccak(address);
            secure_key key;
            for (std::size_t i = 0; i < hash.size(); ++i) {
                key[2 * i] = hash[i] >> 4;
                key[2 * i + 1] = hash[i] & 15;
            }
            return key;
        }

        inline digest as_digest(view bytes) {
            digest hash;
            if (bytes.size() != hash.size())
                throw std::invalid_argument("Invalid Ethereum trie digest width");
            std::copy(bytes.begin(), bytes.end(), hash.begin());
            return hash;
        }

        inline ethereum_l1_account_fields decode_account(view encoded) {
            const auto fields = ethereum_rlp::split_list(encoded);
            if (fields.size() != 4)
                throw std::invalid_argument("Invalid Ethereum account RLP");
            const auto nonce = ethereum_rlp::uint_value(fields[0], 8);
            const auto balance = ethereum_rlp::uint_value(fields[1], 32);
            ethereum_l1_account_fields out {static_cast<std::uint64_t>(nonce), balance,
                                            as_digest(ethereum_rlp::string_value(fields[2])),
                                            as_digest(ethereum_rlp::string_value(fields[3]))};
            return out;
        }

        inline ethereum_l1_account_fields account(view encoded, const digest &empty_code) {
            auto out = decode_account(encoded);
            if (out.nonce == 0 && out.balance == 0 && out.code_hash == empty_code)
                throw std::invalid_argument("The transfer statement requires existing nonempty accounts");
            return out;
        }

        // Consume an Ethereum hex-prefix encoded path against the secure address key.
        // The odd flag embeds the first nibble in byte zero. Even paths have a zero pad.
        inline bool consume_path(view packed, const secure_key &key, std::size_t &depth) {
            if (packed.empty() || packed.size() > 33 || packed.front() >> 4 > 3)
                throw std::invalid_argument("Invalid Ethereum hex-prefix flags or length");
            const bool odd = packed.front() & 0x10;
            const bool leaf = packed.front() & 0x20;
            if (!odd && (packed.front() & 15))
                throw std::invalid_argument("Invalid even Ethereum path prefix");
            const std::size_t skip = odd ? 1 : 2;
            const auto length = 2 * packed.size() - skip;
            if (length > key.size() - depth || (leaf ? depth + length != key.size() : length == 0))
                throw std::invalid_argument("Ethereum compact path has inconsistent key length");
            for (std::size_t i = skip; i < 2 * packed.size(); ++i) {
                const auto nibble = (i % 2 == 0) ? (packed[i / 2] >> 4) : (packed[i / 2] & 15);
                if (nibble != key[depth++])
                    throw std::invalid_argument("Ethereum proof follows a different address");
            }
            return leaf;
        }

        using account_pair = std::array<ethereum_l1_account_fields, 2>;

        inline account_pair authenticate_path(const std::array<digest, 2> &roots, const std::array<secure_key, 3> &keys,
                                              std::size_t index, const ethereum_account_proof &before,
                                              const ethereum_account_proof &after, const digest &empty_code) {
            const auto &key = keys[index];
            // Every branch or extension consumes at least one nibble. Replacing
            // existing account values preserves the Patricia topology, including inline rules:
            // every account leaf exceeds 32 bytes, so all nonempty children are hashed.
            if (before.empty() || before.size() > key.size() + 1 || before.size() != after.size())
                throw std::invalid_argument("Invalid Ethereum account replacement proof length");
            auto expected = roots;
            std::size_t depth = 0;
            bool expect_branch = false;
            for (std::size_t i = 0; i < before.size(); ++i) {
                std::array<std::vector<view>, 2> fields;
                const std::array<view, 2> nodes {before[i], after[i]};
                for (std::size_t side = 0; side < 2; ++side) {
                    if (nodes[side].size() > 532 || ethereum_rlp::keccak(nodes[side]) != expected[side])
                        throw std::invalid_argument("Ethereum account path disagrees with authenticated hash");
                    fields[side] = ethereum_rlp::split_list(nodes[side]);
                }
                if (fields[0].size() != fields[1].size())
                    throw std::invalid_argument("Ethereum account replacement changed trie topology");
                if (fields[0].size() == 17) {
                    if (depth == key.size() || !ethereum_rlp::string_value(fields[0][16]).empty() ||
                        !ethereum_rlp::string_value(fields[1][16]).empty())
                        throw std::invalid_argument("Invalid branch terminal in secure Ethereum account trie");
                    std::array<bool, 16> affected {};
                    for (const auto &other : keys) {
                        if (std::equal(key.begin(), key.begin() + depth, other.begin()))
                            affected[other[depth]] = true;
                    }
                    std::size_t children = 0;
                    for (std::size_t j = 0; j < 16; ++j) {
                        const auto a = ethereum_rlp::string_value(fields[0][j]);
                        const auto b = ethereum_rlp::string_value(fields[1][j]);
                        if (a.size() != b.size() || (!a.empty() && a.size() != 32))
                            throw std::invalid_argument("Invalid account-trie child reference");
                        if (!affected[j] && !std::ranges::equal(a, b))
                            throw std::invalid_argument("Transfer changed another Ethereum account subtree");
                        children += !a.empty();
                        if (j == key[depth])
                            expected = {as_digest(a), as_digest(b)};
                    }
                    if (children < 2)
                        throw std::invalid_argument("Noncanonical unary Ethereum trie branch");
                    ++depth;
                    expect_branch = false;
                    continue;
                }
                if (expect_branch || fields[0].size() != 2)
                    throw std::invalid_argument("Invalid Ethereum short node or extension child");
                const auto path = ethereum_rlp::string_value(fields[0][0]);
                if (!std::ranges::equal(path, ethereum_rlp::string_value(fields[1][0])))
                    throw std::invalid_argument("Transfer changed a compact account-trie path");
                const auto left = ethereum_rlp::string_value(fields[0][1]);
                const auto right = ethereum_rlp::string_value(fields[1][1]);
                if (consume_path(path, key, depth)) {
                    if (i + 1 != before.size())
                        throw std::invalid_argument("Trailing Ethereum account proof nodes");
                    return {account(left, empty_code), account(right, empty_code)};
                }
                expected = {as_digest(left), as_digest(right)};
                expect_branch = true;
            }
            throw std::invalid_argument("Incomplete Ethereum account proof");
        }
    }    // namespace ethereum_state_detail

    // The verifier takes roots from the authenticated Ethereum headers and addresses
    // from the authenticated transaction and beneficiary. All supplied paths are public.
    // Checking unchanged subtrees proves completeness of the three-account write set.
    inline std::array<ethereum_l1_account_change, 3>
        authenticate_l1_transfer_state(const ethereum_rlp::digest &parent_root, const ethereum_rlp::digest &child_root,
                                       const std::array<ethereum_l1_address, 3> &addresses,
                                       const std::array<ethereum_account_proof, 3> &before,
                                       const std::array<ethereum_account_proof, 3> &after,
                                       std::optional<ethereum_rlp::digest> recipient_code = std::nullopt) {
        using namespace ethereum_state_detail;
        const auto empty_code = ethereum_rlp::keccak({});
        const std::array keys {key_for(addresses[0]), key_for(addresses[1]), key_for(addresses[2])};
        if (keys[0] == keys[1] || keys[0] == keys[2] || keys[1] == keys[2])
            throw std::invalid_argument("Ethereum transfer requires distinct sender, recipient and beneficiary");
        std::array<ethereum_l1_account_change, 3> out;
        for (std::size_t i = 0; i < keys.size(); ++i) {
            auto pair = authenticate_path({parent_root, child_root}, keys, i, before[i], after[i], empty_code);
            const bool called = i == 1 && recipient_code.has_value();
            if ((!called && pair[0].storage_root != pair[1].storage_root) || pair[0].code_hash != pair[1].code_hash ||
                (i != 0 && pair[0].nonce != pair[1].nonce))
                throw std::invalid_argument("Transfer changed account storage, code or a non-sender nonce");
            if (called && (*recipient_code == empty_code || pair[0].code_hash != *recipient_code))
                throw std::invalid_argument("Contract code disagrees with the authenticated recipient account");
            if (i < 2 && !called && pair[0].code_hash != empty_code)
                throw std::invalid_argument("This transfer requires sender and recipient with empty code");
            out[i] = {addresses[i], std::move(pair[0]), std::move(pair[1])};
        }
        return out;
    }
}    // namespace nil::blueprint::bbf
