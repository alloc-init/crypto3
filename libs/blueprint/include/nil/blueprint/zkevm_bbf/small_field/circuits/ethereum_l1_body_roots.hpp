#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

#include <nil/blueprint/zkevm_bbf/loaders/ethereum_l1_transfer.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/circuits/ethereum_l1_native_keccak.hpp>
#include <nil/blueprint/zkevm_bbf/types/ethereum_receipt_logs.hpp>
#include <nil/blueprint/zkevm_bbf/types/mpt_policies.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    // Construct the shape locally from the public records on both the prover
    // and verifier. Every index is RLP(index), without a secure-key hash.
    struct ethereum_body_commitment {
        native_keccak_shape shape;
        ethereum_rlp::bytes instance;
        std::optional<std::vector<ethereum_receipt_log>> selected_receipt_logs = std::nullopt;

        template<typename Field>
        std::vector<std::vector<typename Field::value_type>> public_inputs() const {
            return {std::vector<typename Field::value_type>(instance.begin(), instance.end())};
        }
    };

    namespace ethereum_body_detail {
        using namespace ethereum_rlp;

        struct log_hash {
            std::size_t offset, size;
            digest hash;
        };

        class ordered_trie {
            using refs = std::vector<keccak_byte_ref>;
            std::vector<keccak_message_shape> messages;
            bytes instance;

            static refs literals(view raw) {
                refs out;
                for (auto v : raw)
                    out.push_back({keccak_source::literal, v});
                return out;
            }
            static refs cells(std::size_t offset, std::size_t size) {
                refs result;
                for (std::size_t i = 0; i < size; ++i)
                    result.push_back({keccak_source::instance, offset + i});
                return result;
            }
            static void append(refs &to, const refs &from) {
                to.insert(to.end(), from.begin(), from.end());
            }

            std::uint8_t octet(keccak_byte_ref r) const {
                return r.source == keccak_source::literal ? static_cast<std::uint8_t>(r.index) : instance.at(r.index);
            }
            digest hash_node(const refs &node) const {
                bytes encoded;
                encoded.reserve(node.size());
                for (auto ref : node)
                    encoded.push_back(octet(ref));
                return mpt::ethereum_state_trie_policy<> {}.hash(encoded);
            }
            refs frame(std::uint8_t base, refs payload) const {
                if (base == 0x80 && payload.size() == 1 && octet(payload[0]) < 0x80)
                    return payload;
                auto result = literals(length_prefix(base, payload.size()));
                append(result, payload);
                return result;
            }
            refs short_node(view path, bool leaf, const refs &value) const {
                auto fields = literals(encode_bytes(ethereum_rlp::hex_prefix(path, leaf)));
                append(fields, value);
                return frame(0xc0, std::move(fields));
            }
            struct ordered_nodes {
                ordered_trie &trie;
                std::size_t root_offset;
                std::vector<std::pair<std::size_t, std::size_t>> records;

                refs leaf(view path, std::size_t index) const {
                    const auto [offset, size] = records[index];
                    return trie.short_node(path, true, trie.frame(0x80, cells(offset, size)));
                }
                refs extension(view path, const refs &child) const {
                    return trie.short_node(path, false, child);
                }
                refs branch(const std::array<refs, 16> &children) const {
                    refs fields;
                    for (const auto &child : children) {
                        if (child.empty())
                            fields.push_back({keccak_source::literal, 0x80});
                        else
                            append(fields, child);
                    }
                    fields.push_back({keccak_source::literal, 0x80});    // Empty branch terminal.
                    return trie.frame(0xc0, std::move(fields));
                }
                refs reference(refs node) {
                    if (node.size() < mpt::inline_limit)
                        return node;    // An embedded list, without an extra string prefix.
                    const auto digest = trie.hash_node(node);
                    const auto offset = trie.instance.size();
                    trie.instance.insert(trie.instance.end(), digest.begin(), digest.end());
                    trie.messages.push_back({offset, std::move(node)});
                    return trie.frame(0x80, cells(offset, digest.size()));
                }
                digest root(refs node) {
                    // The root always commits to the complete RLP, even when shorter than 32 bytes.
                    const auto computed = trie.hash_node(node);
                    std::copy(computed.begin(), computed.end(), trie.instance.begin() + root_offset);
                    trie.messages.push_back({root_offset, std::move(node)});
                    return computed;
                }
                digest empty_root() {
                    return root(literals(bytes {0x80}));
                }
            };

        public:
            ordered_trie() : instance(64) {
            }

            std::size_t public_size() const {
                return instance.size();
            }
            void bind_header(view header, const digest &identity) {
                const auto offset = instance.size();
                instance.insert(instance.end(), identity.begin(), identity.end());
                messages.push_back({offset, cells(instance.size(), header.size())});
                instance.insert(instance.end(), header.begin(), header.end());
            }
            void bind_log_hash(std::size_t receipts_start, const log_hash &log) {
                messages.push_back({instance.size(), cells(receipts_start + log.offset, log.size)});
                instance.insert(instance.end(), log.hash.begin(), log.hash.end());
            }

            digest add(std::span<const bytes> records, std::size_t root_offset) {
                if (root_offset != 0 && root_offset != 32)
                    throw std::invalid_argument("Invalid body root position");
                ordered_nodes nodes {*this, root_offset, {}};
                nodes.records.reserve(records.size());
                for (const auto &record : records) {
                    if (record.empty())
                        throw std::invalid_argument("Empty Ethereum ordered trie value");
                    nodes.records.emplace_back(instance.size(), record.size());
                    instance.insert(instance.end(), record.begin(), record.end());
                }
                return mpt::ordered_root(records.size(), mpt::ethereum_state_trie_policy<>::ordered_key, nodes);
            }
            ethereum_body_commitment finish() && {
                native_keccak_shape shape;
                shape.public_bytes = instance.size();
                shape.set_messages(messages);
                return {std::move(shape), std::move(instance)};
            }
        };

        struct envelope {
            unsigned type;
            std::vector<view> fields;
        };
        inline envelope decode(view raw) {
            if (raw.empty())
                throw std::invalid_argument("Missing Ethereum body record");
            if (raw[0] >= 0xc0)
                return {0, split_list(raw)};
            if (raw[0] == 1 || raw[0] == 2)
                return {raw[0], split_list(raw.subspan(1))};
            throw std::invalid_argument("Expected a legacy, EIP-2930 or EIP-1559 Paris envelope");
        }
        inline void validate_transaction(const envelope &tx) {
            const auto &f = tx.fields;
            const std::size_t recipient = 3 + tx.type;
            if (f.size() != (tx.type == 0 ? 9 : tx.type == 1 ? 11 : 12))
                throw std::invalid_argument("Incorrect Paris transaction field count");
            for (std::size_t i = 0; i < recipient; ++i)
                uint_value(f[i]);
            const auto to = string_value(f[recipient]);
            if (!to.empty() && to.size() != 20)
                throw std::invalid_argument("Invalid transaction address size");
            uint_value(f[recipient + 1]);
            string_value(f[recipient + 2]);
            if (tx.type) {
                ethereum_paris_detail::access_list_counts(f[recipient + 3]);
            }
            const auto v = uint_value(f[f.size() - 3]);
            if (tx.type && v > 1)
                throw std::invalid_argument("Invalid typed transaction parity");
            uint_value(f[f.size() - 2]);
            uint_value(f.back());
        }
        inline std::uint64_t validate_receipt(const envelope &receipt, view raw, std::size_t offset,
                                              std::array<std::uint8_t, 256> &block_bloom, std::vector<log_hash> &hashes,
                                              std::vector<ethereum_receipt_log> *capture = nullptr) {
            const auto &f = receipt.fields;
            if (f.size() != 4 || uint_value(f[0]) > 1)
                throw std::invalid_argument("Invalid Paris receipt");
            const auto used = ethereum_paris_detail::uint64(f[1]);
            std::array<std::uint8_t, 256> bloom {};
            auto accumulate = [&](view bytes) {
                const digest hash = crypto3::hash<ethereum_keccak>(bytes.begin(), bytes.end());
                hashes.push_back({offset + static_cast<std::size_t>(bytes.data() - raw.data()), bytes.size(), hash});
                for (std::size_t j = 0; j < 6; j += 2) {
                    const auto bit = ((hash[j] & 7u) << 8) | hash[j + 1];
                    bloom[255 - bit / 8] |= static_cast<std::uint8_t>(1u << (bit % 8));
                }
            };
            if (capture && uint_value(f[0]) != 1)
                throw std::invalid_argument("The root execution statement requires a successful receipt");
            visit_ethereum_receipt_logs(f[3], [&](view address, const std::vector<view> &topics, view data) {
                accumulate(address);
                for (auto topic : topics)
                    accumulate(topic);
                if (capture) {
                    auto &log = capture->emplace_back();
                    std::copy(address.begin(), address.end(), log.address.begin());
                    for (auto topic : topics)
                        std::copy(topic.begin(), topic.end(), log.topics.emplace_back().begin());
                    log.data.assign(data.begin(), data.end());
                }
            });
            if (bloom != ethereum_paris_detail::fixed_string<256>(f[2]))
                throw std::invalid_argument("Ethereum receipt Bloom differs from its log addresses and topics");
            for (std::size_t i = 0; i < bloom.size(); ++i)
                block_bloom[i] |= bloom[i];
            return used;
        }
    }    // namespace ethereum_body_detail

    struct ethereum_paris_public_body {
        ethereum_rlp::bytes header;
        std::vector<ethereum_rlp::bytes> transactions;
    };

    inline ethereum_paris_public_body ethereum_paris_body_envelopes(ethereum_rlp::view encoded_block) {
        using namespace ethereum_rlp;
        const auto parts = split_list(encoded_block);
        if (parts.size() != 3 || !split_list(parts[2]).empty())
            throw std::invalid_argument("Expected a complete Paris block with empty ommers");
        ethereum_paris_public_body body {{parts[0].begin(), parts[0].end()}, {}};
        for (auto item : split_list(parts[1])) {
            const auto tx = exact(item);
            if (!tx.list && (tx.payload.empty() || (tx.payload[0] != 1 && tx.payload[0] != 2)))
                throw std::invalid_argument("Invalid typed transaction wrapper in Paris block");
            const auto wire = tx.list ? tx.encoded : tx.payload;
            body.transactions.emplace_back(wire.begin(), wire.end());
        }
        return body;
    }

    // Public, ordered wire envelopes. Typed values include the leading type
    // byte and exclude the RLP string wrapper used by the block's outer list.
    // The verifier checks Bloom bit positions, their union, and cumulative gas
    // on public records. The circuit also hashes each contributing address and
    // topic from those very record cells. Transaction execution is a separate relation.
    inline ethereum_body_commitment ethereum_paris_body_roots(
        ethereum_rlp::view header, const ethereum_rlp::digest &expected_block_hash,
        std::span<const ethereum_rlp::bytes> transactions, std::span<const ethereum_rlp::bytes> receipts,
        std::optional<std::size_t> selected_logs_index = std::nullopt, bool prove_header_hash = false) {
        std::optional<std::vector<ethereum_receipt_log>> selected_logs;
        if (selected_logs_index) {
            if (*selected_logs_index >= receipts.size())
                throw std::invalid_argument("Missing selected receipt");
            selected_logs.emplace();
        }
        const mpt::digest block_hash = crypto3::hash<ethereum_keccak>(header.begin(), header.end());
        if (block_hash != expected_block_hash)
            throw std::invalid_argument("Ethereum body header differs from the expected block hash");
        const auto verified = ethereum_paris_detail::parse_header(header);
        if (transactions.size() != receipts.size())
            throw std::invalid_argument("Expected one receipt per transaction");
        std::uint64_t gas_used = 0;
        std::array<std::uint8_t, 256> bloom {};
        std::vector<ethereum_body_detail::log_hash> log_hashes;
        std::size_t receipt_offset = 0;
        for (std::size_t i = 0; i < transactions.size(); ++i) {
            const auto tx = ethereum_body_detail::decode(transactions[i]);
            const auto receipt = ethereum_body_detail::decode(receipts[i]);
            if (tx.type != receipt.type)
                throw std::invalid_argument("Ethereum transaction and receipt types differ");
            ethereum_body_detail::validate_transaction(tx);
            const auto cumulative =
                ethereum_body_detail::validate_receipt(receipt, receipts[i], receipt_offset, bloom, log_hashes,
                                                       selected_logs_index == i ? &*selected_logs : nullptr);
            if (cumulative <= gas_used)
                throw std::invalid_argument("Ethereum cumulative receipt gas must increase");
            gas_used = cumulative;
            receipt_offset += receipts[i].size();
        }
        if (bloom != verified.bloom || gas_used != verified.gas_used)
            throw std::invalid_argument("Ethereum receipt Bloom or cumulative gas differs from the header");
        ethereum_body_detail::ordered_trie tries;
        if (tries.add(transactions, 0) != verified.transactions)
            throw std::invalid_argument("Ordered Ethereum transaction trie differs from its header root");
        const auto receipts_start = tries.public_size();
        if (tries.add(receipts, 32) != verified.receipts)
            throw std::invalid_argument("Ordered Ethereum receipt trie differs from its header root");
        for (const auto &log : log_hashes)
            tries.bind_log_hash(receipts_start, log);
        if (prove_header_hash)
            tries.bind_header(header, expected_block_hash);
        auto result = std::move(tries).finish();
        result.selected_receipt_logs = std::move(selected_logs);
        return result;
    }
}    // namespace nil::blueprint::bbf::zkevm_small_field
