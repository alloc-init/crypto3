#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string_view>
#include <utility>
#include <vector>

#include <nil/blueprint/zkevm_bbf/big_field/circuits/nil_storage_replacement.hpp>

namespace nil::blueprint::bbf {
    namespace nil_mpt_trace_detail {
        using bytes = std::vector<std::uint8_t>;
        using word = std::array<std::uint8_t, 32>;
        using nodes = nil_state_path::proof_bytes;
        inline constexpr std::string_view schema_hash =
            "e3ae43a88b195e9b52a55dbdd31d1f05754be052dfeef94560cfbf35e05fe83f";

        template<std::size_t N>
        std::array<std::uint8_t, N> hex(std::string_view text) {
            if (text.size() != 2 + 2 * N || !text.starts_with("0x")) {
                throw std::invalid_argument("Nil trace hex field has an invalid prefix or size");
            }
            auto digit = [](char c) -> unsigned {
                if (c >= '0' && c <= '9')
                    return c - '0';
                if (c >= 'a' && c <= 'f')
                    return c - 'a' + 10;
                if (c >= 'A' && c <= 'F')
                    return c - 'A' + 10;
                throw std::invalid_argument("Invalid Nil trace hex digit");
            };
            std::array<std::uint8_t, N> result;
            for (std::size_t i = 0; i < N; ++i) {
                result[i] = 16 * digit(text[2 + 2 * i]) + digit(text[3 + 2 * i]);
            }
            return result;
        }

        template<typename Uint256>
        word value(const Uint256 &v) {
            if (v.word_parts_size() != 4) {
                throw std::invalid_argument("Pinned Nil trace Uint256 needs four uint64 words");
            }
            word result;
            for (std::size_t i = 0; i < result.size(); ++i) {
                result[i] = static_cast<std::uint8_t>(v.word_parts(i / 8) >> (8 * (i % 8)));
            }
            return result;
        }

        template<typename SmartContract>
        bytes account(const SmartContract &v) {
            const auto address = hex<20>(v.address());
            bytes result(address.begin(), address.end());
            result.push_back(v.initialized());
            auto append = [&](const auto &field) { result.insert(result.end(), field.begin(), field.end()); };
            append(v.has_balance() ? value(v.balance()) : word {});
            append(hex<32>(v.token_root()));
            append(hex<32>(v.storage_root()));
            append(hex<32>(v.code_hash()));
            append(hex<32>(v.async_context_root()));
            for (std::uint64_t number : {v.seqno(), v.ext_seqno(), v.request_id()}) {
                for (std::size_t i = 0; i < 8; ++i) {
                    result.push_back(static_cast<std::uint8_t>(number >> (8 * i)));
                }
            }
            return result;
        }

        struct set_proof {
            word key;
            nodes path;
        };

        // mpt.Proof.Encode: LE32 operation, byte-sized key length and path
        // count, then LE32-length-prefixed tagged SSZ nodes from root to leaf.
        inline set_proof decode_set(std::string_view data) {
            auto take = [&](std::size_t n) {
                if (n > data.size())
                    throw std::invalid_argument("Truncated Nil Set proof");
                auto prefix = data.substr(0, n);
                data.remove_prefix(n);
                return prefix;
            };
            auto u32 = [&] {
                const auto raw = take(4);
                std::uint32_t x = 0;
                for (std::size_t i = 0; i < 4; ++i) {
                    x |= std::uint32_t(static_cast<std::uint8_t>(raw[i])) << (8 * i);
                }
                return x;
            };
            if (u32() != 1 || take(1)[0] != 32) {
                throw std::invalid_argument("Expected a Nil Set proof with a raw 32-byte key");
            }
            set_proof result;
            const auto key = take(32);
            std::copy(key.begin(), key.end(), result.key.begin());
            const auto count = static_cast<unsigned char>(take(1)[0]);
            if (count == 0 || count > 65)
                throw std::invalid_argument("Invalid Nil Set proof depth");
            for (unsigned i = 0; i < count; ++i) {
                const auto size = u32();
                // Largest node is a branch with sixteen 32-byte references.
                if (size > 73 + 16 * 32)
                    throw std::invalid_argument("Oversized Nil state node");
                const auto raw = take(size);
                result.path.emplace_back(raw.begin(), raw.end());
            }
            if (!data.empty())
                throw std::invalid_argument("Trailing bytes in Nil Set proof");
            return result;
        }

        struct replacement_path {
            nil_state_path shape;
            nodes before;
        };

        inline replacement_path reverse_replacement(const set_proof &proof, std::span<const std::uint8_t> before_value,
                                                    std::span<const std::uint8_t> after_value, const word &before_root,
                                                    const word &after_root) {
            replacement_path result {nil_state_path::parse(proof.path, proof.key, after_value.size()), proof.path};
            std::size_t depth = 0;
            auto next_nibble = [&] {
                const auto i = depth++;
                return (proof.key[i / 2] >> (i % 2 == 0 ? 4 : 0)) & 15;
            };
            std::span<const std::uint8_t> expected = after_root;
            for (std::size_t i = 0; i < proof.path.size(); ++i) {
                const auto &step = result.shape.nodes[i];
                const auto &raw = proof.path[i];
                if (!std::ranges::equal(nil_poseidon_hash(raw), expected)) {
                    throw std::invalid_argument("Nil post-state proof reference differs from node digest");
                }
                if (step.type == nil_state_path::kind::branch) {
                    ++depth;    // parse selected this branch slot from the proof key
                } else {
                    if (step.nibbles % 2 && raw[14] != next_nibble()) {
                        throw std::invalid_argument("Nil proof path differs from embedded key");
                    }
                    for (std::size_t j = 0; j < step.nibbles / 2; ++j) {
                        auto high = next_nibble();
                        if (raw[15 + j] != 16 * high + next_nibble()) {
                            throw std::invalid_argument("Nil proof path differs from embedded key");
                        }
                    }
                }
                expected = std::span(raw).subspan(step.payload_offset(),
                                                  step.type == nil_state_path::kind::leaf ? after_value.size() : 32);
            }
            if (!std::ranges::equal(expected, after_value) || before_value.size() != after_value.size()) {
                throw std::invalid_argument("Nil trace value differs from authenticated leaf");
            }
            // Existing 32-byte slots and fixed-width accounts preserve the
            // entire topology. Reinsert the old bytes and rehash only this path.
            std::span<const std::uint8_t> replacement = before_value;
            word digest;
            for (std::size_t i = result.before.size(); i-- > 0;) {
                auto &node = result.before[i];
                std::copy(replacement.begin(), replacement.end(),
                          node.begin() + result.shape.nodes[i].payload_offset());
                digest = nil_poseidon_hash(node);
                replacement = digest;
            }
            if (digest != before_root) {
                throw std::invalid_argument("Nil reconstructed membership path differs from pre-state root");
            }
            return result;
        }

        inline void check_key(std::string_view reported, const word &embedded) {
            // d67cbbe serializes the zero-valued GenericTrieUpdateTrace.Key even for nonzero keys.
            const auto key = hex<32>(reported);
            if (key != word {} && key != embedded)
                throw std::invalid_argument("Conflicting Nil trace keys");
        }
    }    // namespace nil_mpt_trace_detail

    // MptTraces uses the generated accessors of executionproofs.MPTTraces from
    // Nil d67cbbe8. trace_idx is a session identifier, never a proof statement.
    template<typename Field, typename MptTraces>
    auto nil_storage_replacement_from_trace(const MptTraces &trace) {
        using namespace nil_mpt_trace_detail;
        using circuit = zkevm_big_field::nil_storage_replacement<Field, GenerationStage::assignment>;
        if (trace.proto_hash() != schema_hash || trace.contract_trie_traces_size() != 1 ||
            trace.storage_traces_by_account().size() != 1) {
            throw std::invalid_argument("Expected the pinned Nil schema with one contract and one storage group");
        }
        const auto &group = *trace.storage_traces_by_account().begin();
        if (group.second.updates_traces_size() != 1)
            throw std::invalid_argument("Expected one Nil slot update");
        const auto &storage = group.second.updates_traces(0);
        const auto &contract = trace.contract_trie_traces(0);
        if (!storage.has_value_before() || !storage.has_value_after() || !contract.has_value_before() ||
            !contract.has_value_after()) {
            throw std::invalid_argument("Nil replacement requires both existing records at both endpoints");
        }
        const auto address = hex<20>(group.first);
        const auto state = decode_set(contract.ssz_proof());
        const auto slot = decode_set(storage.ssz_proof());
        word key {};
        std::copy(address.begin(), address.end(), key.begin() + 12);
        check_key(contract.key(), state.key);
        check_key(storage.key(), slot.key);
        if (state.key != key || hex<20>(contract.value_before().address()) != address ||
            hex<20>(contract.value_after().address()) != address) {
            throw std::invalid_argument("Nil storage group, account key and account address differ");
        }
        auto old_record = account(contract.value_before()), new_record = account(contract.value_after());
        const auto old_root = hex<32>(contract.root_before()), new_root = hex<32>(contract.root_after());
        const auto old_storage = hex<32>(storage.root_before()), new_storage = hex<32>(storage.root_after());
        auto metadata = old_record;
        std::copy(new_storage.begin(), new_storage.end(), metadata.begin() + circuit::storage_root_offset);
        if (metadata != new_record || hex<32>(contract.value_before().storage_root()) != old_storage) {
            throw std::invalid_argument("Nil account metadata or its storage roots differ from slot update");
        }
        const auto old_value = value(storage.value_before()), new_value = value(storage.value_after());
        if (old_value == new_value)
            throw std::invalid_argument("Nil trace contains an unchanged storage value");
        const auto accounts = reverse_replacement(state, old_record, new_record, old_root, new_root);
        const auto slots = reverse_replacement(slot, old_value, new_value, old_storage, new_storage);
        typename circuit::input_type input {};
        std::copy(address.begin(), address.end(), input.address.begin());
        std::copy(slot.key.begin(), slot.key.end(), input.slot.begin());
        auto fill = [](auto &end, const word &root, const word &v, const nodes &accounts, const nodes &slots) {
            std::copy(root.begin(), root.end(), end.root.begin());
            std::copy(v.begin(), v.end(), end.value.begin());
            for (const auto &node : accounts)
                end.account_proof.emplace_back(node.begin(), node.end());
            for (const auto &node : slots)
                end.storage_proof.emplace_back(node.begin(), node.end());
        };
        fill(input.before, old_root, old_value, accounts.before, slots.before);
        fill(input.after, new_root, new_value, state.path, slot.path);
        return std::pair {nil_storage_replacement_shape {accounts.shape, slots.shape}, std::move(input)};
    }
}    // namespace nil::blueprint::bbf
