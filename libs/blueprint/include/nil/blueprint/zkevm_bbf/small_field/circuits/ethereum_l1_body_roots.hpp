#pragma once

#include <algorithm>
#include <cstddef>
#include <span>
#include <stdexcept>
#include <vector>

#include <nil/blueprint/zkevm_bbf/loaders/ethereum_l1_transfer.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/circuits/ethereum_l1_native_keccak.hpp>
#include <nil/blueprint/zkevm_bbf/types/ethereum_receipt_logs.hpp>
#include <optional>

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
            struct entry {
                bytes key;
                refs value;
            };
            std::vector<keccak_message_shape> messages;
            bytes instance;
            bool collect_wiring;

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
                return keccak(encoded);
            }
            refs frame(std::uint8_t base, refs payload) const {
                if (base == 0x80 && payload.size() == 1 && octet(payload[0]) < 0x80)
                    return payload;
                bytes prefix;
                if (payload.size() < 56) {
                    prefix.push_back(static_cast<std::uint8_t>(base + payload.size()));
                } else {
                    auto length = big_endian(payload.size());
                    prefix.push_back(static_cast<std::uint8_t>(base + 55 + length.size()));
                    prefix.insert(prefix.end(), length.begin(), length.end());
                }
                auto result = literals(prefix);
                append(result, payload);
                return result;
            }
            refs short_node(view path, bool leaf, const refs &value) const {
                const bool odd = path.size() % 2;
                bytes packed {static_cast<std::uint8_t>((leaf ? 0x20 : 0) + (odd ? 0x10 + path[0] : 0))};
                for (std::size_t i = odd; i < path.size(); i += 2)
                    packed.push_back(static_cast<std::uint8_t>(16 * path[i] + path[i + 1]));
                auto fields = literals(encode_bytes(packed));
                append(fields, value);
                return frame(0xc0, std::move(fields));
            }
            refs child_ref(refs node) {
                if (node.size() < 32)
                    return node;    // An embedded list, without an extra string prefix.
                const auto digest = hash_node(node);
                if (!collect_wiring)
                    return literals(encode_bytes(digest));
                const auto offset = instance.size();
                instance.insert(instance.end(), digest.begin(), digest.end());
                messages.push_back({offset, std::move(node)});
                return frame(0x80, cells(offset, digest.size()));
            }
            refs build(std::span<const entry> items, std::size_t depth) {
                if (items.empty())
                    return literals(bytes {0x80});
                const auto first = view(items.front().key).subspan(depth);
                if (items.size() == 1)
                    return short_node(first, true, frame(0x80, items.front().value));
                const auto last = view(items.back().key).subspan(depth);
                const auto prefix =
                    std::mismatch(first.begin(), first.end(), last.begin(), last.end()).first - first.begin();
                if (prefix != 0) {
                    return short_node(first.first(prefix), false, child_ref(build(items, depth + prefix)));
                }
                refs fields;
                for (unsigned nibble = 0; nibble < 16; ++nibble) {
                    // Canonical integer RLP keys are prefix-free: branch values are always empty.
                    std::size_t count = 0;
                    while (count < items.size() && items[count].key.at(depth) == nibble)
                        ++count;
                    if (count)
                        append(fields, child_ref(build(items.first(count), depth + 1)));
                    else
                        fields.push_back({keccak_source::literal, 0x80});
                    items = items.subspan(count);
                }
                fields.push_back({keccak_source::literal, 0x80});
                return frame(0xc0, std::move(fields));
            }

        public:
            explicit ordered_trie(bool collect_wiring = true) : instance(64), collect_wiring(collect_wiring) {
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
                std::vector<entry> entries;
                entries.reserve(records.size());
                for (std::size_t i = 0; i < records.size(); ++i) {
                    if (records[i].empty())
                        throw std::invalid_argument("Empty Ethereum ordered trie value");
                    bytes key;
                    for (auto v : encode_uint(i)) {
                        key.push_back(v >> 4);
                        key.push_back(v & 15);
                    }
                    entries.push_back({std::move(key), cells(instance.size(), records[i].size())});
                    instance.insert(instance.end(), records[i].begin(), records[i].end());
                }
                std::ranges::sort(entries, {}, &entry::key);
                auto root = build(entries, 0);
                const auto computed = hash_node(root);
                if (collect_wiring) {
                    if (root_offset != 0 && root_offset != 32)
                        throw std::invalid_argument("Invalid body root position");
                    std::copy(computed.begin(), computed.end(), instance.begin() + root_offset);
                    messages.push_back({root_offset, std::move(root)});    // Even a short root is hashed.
                }
                return computed;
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
                const auto digest = keccak(bytes);
                hashes.push_back({offset + static_cast<std::size_t>(bytes.data() - raw.data()), bytes.size(), digest});
                for (std::size_t j = 0; j < 6; j += 2) {
                    const auto bit = ((digest[j] & 7u) << 8) | digest[j + 1];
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

    // Ethereum's ordered MPT root of the supplied nonempty wire values. The empty
    // list gives keccak(0x80). This also works for arbitrary short byte strings.
    inline ethereum_rlp::digest ethereum_ordered_trie_root(std::span<const ethereum_rlp::bytes> records) {
        return ethereum_body_detail::ordered_trie(false).add(records, 0);
    }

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
        if (ethereum_rlp::keccak(header) != expected_block_hash)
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
