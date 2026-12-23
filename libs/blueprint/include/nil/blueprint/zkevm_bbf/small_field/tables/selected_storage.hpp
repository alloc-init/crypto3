#pragma once

#include <optional>
#include <nil/blueprint/bbf/generic.hpp>
#include <nil/blueprint/zkevm_bbf/types/execution_block_context.hpp>
#include <nil/blueprint/zkevm_bbf/types/execution_code_identity.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/rw_256.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_storage_change.hpp>
#include <nil/blueprint/zkevm_bbf/types/rw_operation_type.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    enum class storage_proof_mode {
        disabled,
        selected_slot,
        selected_slot_with_root_code,
        selected_slot_with_root_code_and_sender
    };

    constexpr bool binds_root_code(storage_proof_mode mode) {
        return mode == storage_proof_mode::selected_slot_with_root_code ||
               mode == storage_proof_mode::selected_slot_with_root_code_and_sender;
    }

    template<typename Field>
    std::vector<std::vector<typename Field::value_type>>
        selected_storage_public_inputs(typename Field::value_type challenge, const nil_storage_change &change,
                                       std::optional<execution_block_context> block = std::nullopt) {
        using value = typename Field::value_type;
        auto statement = block ? block->public_inputs<Field>(challenge) : std::vector<std::vector<value>> {{challenge}};
        const auto bytes = change.bytes();
        statement[0].insert(statement[0].end(), bytes.begin(), bytes.end());
        return statement;
    }

    template<typename Field>
    std::vector<std::vector<typename Field::value_type>>
        selected_storage_code_public_inputs(typename Field::value_type challenge, const nil_storage_change &change,
                                            const execution_code_identity &identity,
                                            std::optional<execution_block_context> block = std::nullopt) {
        auto statement = selected_storage_public_inputs<Field>(challenge, change, block);
        const auto fields = identity.fields<typename Field::value_type>();
        statement[0].insert(statement[0].end(), fields.begin(), fields.end());
        return statement;
    }

    template<typename Field, GenerationStage stage>
    class selected_storage : public generic_component<Field, stage> {
        using base = generic_component<Field, stage>;

    public:
        using typename base::context_type;
        using typename base::TYPE;
        using public_bytes = std::array<TYPE, 116>;

        selected_storage(context_type &ctx, const public_bytes &bytes) : base(ctx, false) {
            // Terminal persistent-storage write in the block frame (RW 1) with zero parent and field.
            std::vector<TYPE> tuple {1, 0, std::size_t(rw_operation_type::state), 1, 0, 0};
            std::size_t column = 0;
            auto append_word = [&](std::size_t offset, std::size_t length, bool little_endian) {
                for (std::size_t i = 0; i < length; i += 2, ++column) {
                    const auto hi_pos = little_endian ? offset + length - 1 - i : offset + i;
                    const auto lo_pos = little_endian ? hi_pos - 1 : hi_pos + 1;
                    TYPE hi {}, lo {};
                    if constexpr (stage == GenerationStage::assignment) {
                        hi = bytes[hi_pos];
                        lo = bytes[lo_pos];
                    }
                    this->allocate(hi, column, 0);
                    this->allocate(lo, column, 1);
                    this->copy_constrain(hi, bytes[hi_pos]);
                    this->copy_constrain(lo, bytes[lo_pos]);
                    this->lookup(hi, "byte_range_table/full");
                    this->lookup(lo, "byte_range_table/full");
                    tuple.push_back(hi * 256 + lo);
                }
            };
            append_word(0, 20, false);
            append_word(20, 32, false);
            append_word(52, 32, true);
            append_word(84, 32, true);
            this->lookup(tuple, "zkevm_final_storage");
        }

        // The selected execution has one root frame. Its first executable
        // row supplies both IDs; transitions keep them fixed through root halt.
        static void bind_root_code(context_type &ctx, const public_bytes &storage,
                                   const std::array<TYPE, execution_code_identity::field_count> &identity,
                                   const TYPE &root_call, const TYPE &executed_code) {
            std::size_t column = 0;
            auto cell = [&](const TYPE &source) {
                TYPE result;
                if constexpr (stage == GenerationStage::assignment)
                    result = source;
                ctx.allocate(result, column++, 0, column_type::witness);
                ctx.copy_constrain(result, source);
                return result;
            };
            std::array<TYPE, 10> address;
            for (std::size_t i = 0; i < address.size(); ++i) {
                const TYPE high = cell(storage[2 * i]);
                const TYPE low = cell(storage[2 * i + 1]);
                address[i] = high * 256 + low;
            }
            auto address_row = rw_256_table<Field, stage>::call_context_read_only_16_bit_lookup(
                cell(root_call), std::size_t(call_context_field::call_context_address), address);
            ctx.lookup(address_row, "zkevm_rw_256");
            std::vector<TYPE> hash_row {TYPE(1), cell(executed_code)};
            for (const auto &field : identity)
                hash_row.push_back(cell(field));
            ctx.lookup(hash_row, "keccak_bytecode_hashes");
            std::vector<TYPE> header {TYPE(1), TYPE(0), hash_row[2], TYPE(0), hash_row[1]};
            ctx.lookup(header, "zkevm_bytecode");
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_small_field
