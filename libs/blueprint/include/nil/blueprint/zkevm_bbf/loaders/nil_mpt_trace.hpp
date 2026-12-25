#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <utility>

#include <nil/blueprint/zkevm_bbf/big_field/circuits/nil_storage_replacement.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_mpt_trace.hpp>

namespace nil::blueprint::bbf {
    namespace nil_mpt_trace_detail {
        using word = nil_mpt_trace::word;
        using nodes = nil_state_path::proof_bytes;

        struct replacement_path {
            nil_state_path shape;
            nodes before;
        };

        inline replacement_path reverse_replacement(const nil_mpt_trace::set_proof &proof,
                                                    std::span<const std::uint8_t> before_value,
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

        inline void check_key(const word &reported, const word &embedded) {
            // The pinned node leaves the separate key zero even for nonzero keys.
            if (reported != word {} && reported != embedded)
                throw std::invalid_argument("Conflicting Nil trace keys");
        }
    }    // namespace nil_mpt_trace_detail

    // trace_idx identifies the capture session and is not part of the proof statement.
    template<typename Field>
    auto nil_storage_replacement_from_trace(const nil_mpt_trace &trace) {
        using namespace nil_mpt_trace_detail;
        using circuit = zkevm_big_field::nil_storage_replacement<Field, GenerationStage::assignment>;
        const auto &address = trace.address;
        const auto &contract = trace.account;
        const auto &storage = trace.storage;
        const auto &state = contract.proof;
        const auto &slot = storage.proof;
        word key {};
        std::copy(address.begin(), address.end(), key.begin() + 12);
        check_key(contract.key, state.key);
        check_key(storage.key, slot.key);
        const auto &old_record = contract.value_before;
        const auto &new_record = contract.value_after;
        if (state.key != key || !std::equal(address.begin(), address.end(), old_record.begin()) ||
            !std::equal(address.begin(), address.end(), new_record.begin()))
            throw std::invalid_argument("Nil storage group, account key and account address differ");
        if (old_record[address.size()] > 1 || new_record[address.size()] > 1)
            throw std::invalid_argument("Invalid Nil account initialization flag");
        const auto &old_root = contract.root_before;
        const auto &new_root = contract.root_after;
        const auto &old_storage = storage.root_before;
        const auto &new_storage = storage.root_after;
        auto metadata = old_record;
        std::copy(new_storage.begin(), new_storage.end(), metadata.begin() + circuit::storage_root_offset);
        if (metadata != new_record ||
            !std::equal(old_storage.begin(), old_storage.end(), old_record.begin() + circuit::storage_root_offset))
            throw std::invalid_argument("Nil account metadata or its storage roots differ from slot update");
        const auto &old_value = storage.value_before;
        const auto &new_value = storage.value_after;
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
