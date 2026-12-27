#pragma once

#include <algorithm>
#include <array>
#include <bit>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

#include <nil/crypto3/container/mpt/trie.hpp>

#include <nil/blueprint/zkevm_bbf/types/ethereum_hash.hpp>
#include <nil/blueprint/zkevm_bbf/types/ethereum_rlp.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_nodes.hpp>

namespace nil::blueprint::bbf::mpt {
    using crypto3::containers::mpt::authenticated_trie;
    using crypto3::containers::mpt::ordered_root;
    using crypto3::containers::mpt::ordered_trie_root;
    using crypto3::containers::mpt::trie_policy;

    // Ethereum uses secure state keys and raw RLP indices for ordered records.
    template<crypto3::containers::mpt::TrieHash Hash = ethereum_keccak,
             typename Observer = crypto3::containers::mpt::native_trie_observer>
    struct ethereum_state_trie_policy : trie_policy<Hash, 532, Observer> {
        using trie_policy<Hash, 532, Observer>::trie_policy;
        using byte_type = std::uint8_t;
        static constexpr const char *missing_node = "Missing authenticated Ethereum trie node";
        digest ordered_root(view encoded) const {
            return this->hash(encoded);
        }

        digest empty_root() const {
            return this->hash(bytes {0x80});
        }

        bytes key(view raw) const {
            return crypto3::containers::mpt::nibbles(this->hash(raw));
        }

        static bytes ordered_key(std::size_t index) {
            return ethereum_rlp::encode_uint(index);
        }

        bytes ordered_short_node(view path, view payload, bool leaf) const {
            if (leaf && payload.empty())
                throw std::invalid_argument("Empty Ethereum ordered trie value");
            return short_node(path, payload, leaf);
        }

        bytes ordered_branch(const std::array<bytes, 16> &children) const {
            return branch(children);
        }

        static bytes reference(view encoded) {
            const auto ref = ethereum_rlp::exact(encoded);
            if (ref.list) {
                if (encoded.size() >= mpt::inline_limit)
                    throw std::invalid_argument("Oversized embedded Ethereum trie node");
                return {encoded.begin(), encoded.end()};
            }
            if (!ref.payload.empty() && ref.payload.size() != mpt::inline_limit)
                throw std::invalid_argument("Invalid Ethereum trie reference width");
            return {ref.payload.begin(), ref.payload.end()};
        }

        static bytes encode_reference(view ref) {
            if (ref.empty() || ref.size() == mpt::inline_limit)
                return ethereum_rlp::encode_bytes(ref);
            return {ref.begin(), ref.end()};
        }

        mpt::node decode(view raw) const {
            const auto fields = ethereum_rlp::split_list(raw);
            mpt::node out;
            if (fields.size() == 2) {
                auto [leaf, path] = ethereum_rlp::unpack_hex_prefix(ethereum_rlp::string_value(fields[0]));
                out.type = leaf ? mpt::node_kind::leaf : mpt::node_kind::extension;
                out.path = std::move(path);
                if (leaf) {
                    const auto value = ethereum_rlp::string_value(fields[1]);
                    out.payload.assign(value.begin(), value.end());
                } else {
                    out.payload = reference(fields[1]);
                }
            } else {
                if (fields.size() != 17 || !ethereum_rlp::string_value(fields[16]).empty())
                    throw std::invalid_argument("Invalid Ethereum secure trie branch");
                out.type = mpt::node_kind::branch;
                for (std::size_t i = 0; i < out.children.size(); ++i)
                    out.children[i] = reference(fields[i]);
            }
            return out;
        }

        bytes short_node(view key, view payload, bool leaf) const {
            const auto packed = ethereum_rlp::hex_prefix(key, leaf);
            const auto entry = leaf ? ethereum_rlp::encode_bytes(payload) : encode_reference(payload);
            const auto node = ethereum_rlp::encode_list({ethereum_rlp::encode_bytes(packed), entry});
            this->claims.observe_short_node(key, leaf, entry, node);
            return node;
        }

        bytes branch(const std::array<bytes, 16> &children) const {
            std::vector<bytes> entries;
            entries.reserve(17);
            for (const auto &child : children)
                entries.push_back(encode_reference(child));
            entries.push_back({0x80});    // No terminal values for prefix-free keys.
            const auto encoded = ethereum_rlp::encode_list(entries);
            this->claims.observe_branch(entries, encoded);
            return encoded;
        }
    };

    // A full Nil branch has a tag, two offsets, 16 list offsets and 16 digests.
    template<crypto3::containers::mpt::TrieHash Hash>
    struct nil_state_trie_policy : trie_policy<Hash, 73 + 16 * inline_limit>, nil_ordered_encoding<std::uint8_t> {
        using kind = node_kind;
        static constexpr const char *missing_node = "Missing authenticated Nil trie node";

        bytes key(view raw) const {
            if (raw.size() != 20 && raw.size() != 32)
                throw std::invalid_argument("Expected a Nil address or storage key");
            digest padded {};
            std::copy_backward(raw.begin(), raw.end(), padded.end());
            return crypto3::containers::mpt::nibbles(padded);
        }

        mpt::node decode(view raw) const {
            const auto shape = nil_state_path_node::parse(raw);
            mpt::node out;
            out.type = shape.type;
            if (shape.type == kind::branch) {
                auto refs = raw.last(32 * std::popcount(shape.children));
                for (unsigned i = 0; i < 16; ++i) {
                    if (shape.children & (1u << i)) {
                        out.children[i].assign(refs.begin(), refs.begin() + 32);
                        refs = refs.subspan(32);
                    }
                }
            } else {
                out.path = crypto3::containers::mpt::nibbles(raw.subspan(15, shape.nibbles / 2));
                if (shape.nibbles % 2)
                    out.path.insert(out.path.begin(), raw[14]);
                out.payload.assign(raw.begin() + shape.payload_offset(), raw.end());
            }
            return out;
        }

        bytes short_node(view path, view payload, bool leaf) const {
            const auto type = leaf ? kind::leaf : kind::extension;
            if (!nil_state_path_node::valid_short_node(type, path.size(), payload.size()) ||
                std::ranges::any_of(path, [](auto n) { return n > 15; }))
                throw std::invalid_argument("Invalid Nil state trie path or payload");
            return nil_trie_detail::encode_path_node<std::uint8_t>(static_cast<std::uint8_t>(type), path, payload);
        }

        bytes branch(const std::array<bytes, 16> &children) const {
            unsigned count = 0;
            for (const auto &child : children) {
                if (child.empty())
                    continue;
                if (child.size() != 32)
                    throw std::invalid_argument("Invalid Nil state branch reference size");
                ++count;
            }
            if (count < 2)
                throw std::invalid_argument("Invalid Nil state branch");
            return nil_trie_detail::encode_branch(children);
        }
    };

    using ethereum_authenticated_trie = authenticated_trie<ethereum_state_trie_policy<>>;
    template<crypto3::containers::mpt::TrieHash Hash>
    using nil_authenticated_trie = authenticated_trie<nil_state_trie_policy<Hash>>;

    // d67cbbe BlockGenerator.prepareExecutionState assigns Proposal.ShardHashes
    // keys 1..n. ShardId.Bytes is two bytes in big-endian order and each SSZ
    // value is the unmodified 32-byte child block hash.
    template<crypto3::containers::mpt::OrderedTriePolicy Policy>
    digest nil_child_blocks_root(std::span<const digest> child_hashes, const Policy &policy = {}) {
        if (child_hashes.size() > std::numeric_limits<std::uint16_t>::max()) {
            throw std::invalid_argument("Nil child shard IDs must fit the two-byte trie key");
        }
        auto shard_key = [](std::size_t index) {
            const auto shard = static_cast<std::uint16_t>(index + 1);
            return std::array {static_cast<std::uint8_t>(shard >> 8), static_cast<std::uint8_t>(shard)};
        };
        using nodes = crypto3::containers::mpt::ordered_nodes<Policy, digest>;
        return mpt::ordered_root(child_hashes.size(), shard_key, nodes {child_hashes, policy});
    }
}    // namespace nil::blueprint::bbf::mpt
