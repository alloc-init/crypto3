#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <numeric>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>
#include <nil/blueprint/zkevm_bbf/types/nil_byte_policy.hpp>
#include <nil/blueprint/bbf/components/hashes/poseidon/plonk/poseidon.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/subcomponents/nil_refund_account_creation.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_receipt_ssz.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_transaction_ssz.hpp>

namespace nil::blueprint::bbf::zkevm_big_field {
    // d67cbbe handles a refund before calling the VM. Its native effect is a
    // checked credit to the destination. The body circuit supplies the ordered
    // transaction and receipt bytes, including their hash, offsets and Bloom.
    template<typename Field, GenerationStage stage>
    class nil_internal_refund : public generic_component<Field, stage> {
        using base = generic_component<Field, stage>;
        using creation = nil_refund_account_creation<Field, stage>;
        using membership = nil_trie_membership<Field, stage>;
        using hash = components::poseidon<Field, stage, nil_byte_policy>;
        using typename base::context_type;
        static constexpr auto account_size = nil_smart_contract_layout::encoded_size;
        static constexpr std::size_t balance_offset = 21;
        static constexpr std::size_t value_offset = 133;
        static constexpr std::size_t account_rows = (account_size + 31) / 32;

    public:
        using typename base::TYPE;
        using proof_type = typename membership::proof_type;
        using word = std::array<TYPE, 32>;
        word updated_root;

        static std::size_t get_rows(const nil_state_path &shape, bool create = false,
                                    const nil_state_path *sibling = nullptr) {
            if (create)
                return 1 + creation::get_rows(shape, sibling);
            std::size_t rows = 1 + account_rows + membership::get_rows(shape, account_size) + 32;
            for (const auto &node : shape.nodes)
                rows += hash::get_rows(node.encoded_size(account_size));
            return rows;
        }

        nil_internal_refund(context_type &ctx, const nil_state_path &shape, proof_type proof, const word &before,
                            const std::vector<TYPE> &tx, const std::vector<TYPE> &receipt, std::uint32_t shard,
                            bool create = false, const nil_state_path *sibling = nullptr,
                            proof_type sibling_proof = {}) : base(ctx, false) {
            const auto path_rows = membership::get_rows(shape, account_size);
            if (tx.size() != nil_transaction_shape::fixed_size || receipt.size() != nil_receipt_shape::logs_start)
                throw std::invalid_argument("Nil refund requires empty variable transaction fields and no logs");
            TYPE zero {};
            this->allocate(zero, 0, 0);
            this->constrain(zero);
            this->constrain(tx[0] - 5);    // Internal | Refund
            for (std::size_t i = 1; i < 33; ++i)
                this->copy_constrain(tx[i], zero);    // FeeCredit
            for (std::size_t i = 169; i < 177; ++i)
                this->copy_constrain(tx[i], zero);    // RequestId
            const auto destination = std::span(tx).subspan(nil_transaction_shape::to_offset, 20);
            this->constrain(destination[0] - (shard >> 8));
            this->constrain(destination[1] - (shard & 255));
            this->constrain(receipt[0] - 1);
            for (std::size_t i = 1; i < 13; ++i)
                this->copy_constrain(receipt[i], zero);    // Status, GasUsed
            for (std::size_t i = 281; i < 293; ++i)
                this->copy_constrain(receipt[i], zero);    // Range and FailedPc
            for (std::size_t i = 0; i < 20; ++i)
                this->copy_constrain(receipt[325 + i], destination[i]);
            for (std::size_t i = 345; i < 377; ++i)
                this->copy_constrain(receipt[i], zero);    // Forwarded

            word key;
            key.fill(zero);
            std::copy(destination.begin(), destination.end(), key.begin() + 12);
            if (create) {
                std::vector<std::size_t> columns(hash::witness_columns);
                std::iota(columns.begin(), columns.end(), 0);
                auto creation_ctx = ctx.subcontext(columns, 1, creation::get_rows(shape, sibling));
                std::array<TYPE, account_size> record;
                record.fill(zero);
                std::copy(destination.begin(), destination.end(), record.begin());
                std::copy_n(tx.begin() + value_offset, 32, record.begin() + balance_offset);
                creation inserted(creation_ctx, shape, std::move(proof), sibling, std::move(sibling_proof), before, key,
                                  record, zero);
                updated_root = inserted.updated_root;
                return;
            }
            const auto offset = shape.nodes.back().payload_offset();
            std::array<TYPE, account_size> record {};
            if constexpr (stage == GenerationStage::assignment) {
                if (proof.size() != shape.nodes.size() || proof.back().size() != offset + account_size)
                    throw std::invalid_argument("Nil refund requires a pre-state path to an existing recipient");
                std::copy_n(proof.back().begin() + offset, account_size, record.begin());
            }
            for (std::size_t i = 0; i < account_size; ++i)
                this->allocate(record[i], i % 32, 1 + i / 32);
            for (std::size_t i = 0; i < 20; ++i)
                this->copy_constrain(record[i], destination[i]);
            // AccountState.Commit emits Initialised=false at this node revision.
            this->copy_constrain(record[20], zero);
            std::vector<std::size_t> columns(hash::witness_columns);
            std::iota(columns.begin(), columns.end(), 0);
            std::size_t row = 1 + account_rows;
            auto path_ctx = ctx.subcontext(columns, row, path_rows);
            membership opened(path_ctx, shape, std::move(proof), before, key, record);
            row += path_rows;

            word updated;
            TYPE carry = zero;
            for (std::size_t i = 0; i < 32; ++i, ++row) {
                const TYPE old = local(record[balance_offset + i], 0, row);
                const TYPE amount = local(tx[value_offset + i], 1, row);
                const TYPE incoming = local(carry, 2, row);
                TYPE byte {}, outgoing {};
                if constexpr (stage == GenerationStage::assignment) {
                    const auto sum = static_cast<unsigned>((old + amount + incoming).to_integral());
                    byte = sum & 255;
                    outgoing = sum >> 8;
                }
                this->allocate(byte, 3, row);
                this->allocate(outgoing, 4, row);
                this->lookup(byte, "byte_range_table/full");
                this->constrain(outgoing * (outgoing - 1));
                this->constrain(old + amount + incoming - byte - 256 * outgoing);
                updated[i] = byte;
                carry = outgoing;
            }
            this->constrain(carry);    // AddBalance rejects uint256 overflow.

            // Rewrite only the balance and then each selected child reference.
            // All remaining SSZ bytes and sibling references come from the old authenticated path.
            for (std::size_t i = shape.nodes.size(); i-- > 0;) {
                const auto &node = shape.nodes[i];
                auto &bytes = opened.nodes[i];
                const auto start =
                    node.payload_offset() + (node.type == nil_state_path::kind::leaf ? balance_offset : 0);
                std::copy(updated.begin(), updated.end(), bytes.begin() + start);
                const auto n = hash::get_rows(bytes.size());
                auto hash_ctx = ctx.subcontext(columns, row, n);
                updated = hash(hash_ctx, bytes).digest;
                row += n;
            }
            updated_root = updated;
        }

    private:
        TYPE local(const TYPE &source, std::size_t col, std::size_t row) {
            TYPE value {};
            if constexpr (stage == GenerationStage::assignment)
                value = source;
            this->allocate(value, col, row);
            this->copy_constrain(value, source);
            return value;
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_big_field
