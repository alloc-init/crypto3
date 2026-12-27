#pragma once

#include <array>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/error_gas.hpp>
#include <numeric>
#include <nil/blueprint/zkevm_bbf/opcodes/bounded_memory_range.hpp>
#include <nil/blueprint/zkevm_bbf/opcodes/memory_access.hpp>
#include <nil/blueprint/zkevm_bbf/opcodes/one_row.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/abstract_opcode.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/call_frame.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/memory_expansion.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/rw_256.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename FieldType, GenerationStage stage, bool out_of_gas = false>
    class zkevm_mcopy_bbf : public generic_component<FieldType, stage> {
        using base = generic_component<FieldType, stage>;
        using base::allocate;
        using base::constrain;
        using base::lookup;
        using typename base::context_type;

    public:
        using typename base::TYPE;

        zkevm_mcopy_bbf(context_type &context, const opcode_input_type<FieldType, stage> &state,
                        bool prove_rollback = false) : base(context, false) {
            using Range = zkevm_common::bounded_memory_range<FieldType, stage, MAX_ZKEVM_MEMORY_SIZE>;
            using RW = rw_256_table<FieldType, stage>;

            typename Range::input_type destination {}, source {};
            TYPE current_words {}, stack_after {};
            if constexpr (stage == GenerationStage::assignment) {
                const auto dst = w_to_16(state.stack_top());
                const auto src = w_to_16(state.stack_top(1));
                const auto len = w_to_16(state.stack_top(2));
                for (std::size_t i = 0; i < 16; ++i) {
                    destination.stack_offset[i] = dst[i];
                    source.stack_offset[i] = src[i];
                    destination.stack_length[i] = len[i];
                }
                current_words = (state.memory_size() + 31) / 32;
                stack_after = state.stack_size() - 3;
            }
            for (std::size_t i = 0; i < 16; ++i) {
                allocate(destination.stack_offset[i], i, 0);
                allocate(source.stack_offset[i], 16 + i, 0);
                allocate(destination.stack_length[i], 32 + i, 0);
            }
            source.stack_length = destination.stack_length;
            auto dest_context = context.subcontext({48, 49, 50, 51, 52, 53, 54}, 0, 1);
            auto src_context = context.subcontext({55, 56, 57, 58, 59, 60, 61}, 0, 1);
            const Range dst(dest_context, destination), src(src_context, source);
            allocate(current_words, 62, 0);
            allocate(stack_after, 63, 0);
            lookup(stack_after, "chunk_16_bits/full");
            lookup(TYPE(1021) - stack_after, "chunk_16_bits/full");

            // The executor range-checks the first three difference limbs in columns 0..2.
            auto max_context = context.subcontext({0, 1, 2, 16, 17, 18}, 1, 1);
            const max_30<FieldType, stage> max_offset(max_context, dst.memory_offset, src.memory_offset);
            TYPE end = max_offset.max + dst.length;
            allocate(end, 19, 1);
            std::vector<std::size_t> expansion_columns(31);
            std::iota(expansion_columns.begin(), expansion_columns.end(), 20);
            auto expansion_context = context.subcontext(expansion_columns, 1, 1);
            const memory_expansion<FieldType, stage> expansion(expansion_context, current_words, end, dst.length);
            TYPE gas_cost = zkevm_common::memory_copy_cost(expansion.length_words, expansion.cost);
            allocate(gas_cost, 51, 1);

            if constexpr (stage == GenerationStage::constraints) {
                const auto call = state.call_id(1), counter = state.rw_counter(1);
                lookup(RW::stack_16_bit_lookup(call, stack_after + 2, counter, TYPE(0), destination.stack_offset),
                       "zkevm_rw_256");
                lookup(RW::stack_16_bit_lookup(call, stack_after + 1, counter + 1, TYPE(0), source.stack_offset),
                       "zkevm_rw_256");
                lookup(RW::stack_16_bit_lookup(call, stack_after, counter + 2, TYPE(0), destination.stack_length),
                       "zkevm_rw_256");
                constrain(state.memory_size(1) - current_words);
                constrain(state.stack_size(1) - stack_after - 3);
            }

            if constexpr (out_of_gas) {
                // Both bounded ranges end at or below 4 MiB. The maximum possible
                // charge fits in 26 bits, including the per-word copy cost.
                TYPE low {}, high {};
                if constexpr (stage == GenerationStage::assignment) {
                    const auto cost = std::size_t(gas_cost.to_integral());
                    const auto deficit = cost > state.gas() ? cost - state.gas() - 1 : 0;
                    low = deficit % 65536;
                    high = deficit / 65536;
                }
                allocate(low, 52, 1);
                allocate(high, 53, 1);
                lookup(low, "chunk_16_bits/full");
                lookup(high, "chunk_16_bits/full");
                lookup(TYPE(1023) - high, "chunk_16_bits/full");
                if constexpr (stage == GenerationStage::constraints)
                    constrain(gas_cost - state.gas(1) - 1 - low - 65536 * high);
                std::vector<std::size_t> columns(33);
                std::iota(columns.begin(), columns.end(), 16);
                auto halt_context = context.subcontext(columns, 2, 1);
                zkevm_exception_halt_bbf<FieldType, stage, zkevm_opcode::error_mcopy> halt(halt_context, state,
                                                                                           prove_rollback);
            } else if constexpr (stage == GenerationStage::constraints) {
                const TYPE call = state.call_id(1), read = state.rw_counter(1) + 3;
                lookup(frame_copy_tuple<FieldType, stage>(copy_operand_type::memory, call, src.memory_offset, read,
                                                          copy_operand_type::memory, call, dst.memory_offset,
                                                          read + dst.length, dst.length, dst.has_data),
                       "zkevm_call_copy");
                constrain(state.pc_next() - state.pc(1) - 1);
                constrain(state.stack_size_next() - stack_after);
                constrain(state.memory_size_next() - expansion.next_words);
                constrain(state.rw_counter_next() - read - 2 * dst.length);
                constrain(state.gas(1) - state.gas_next() - gas_cost);
            }
        }
    };

    template<typename Field, GenerationStage Stage>
    using zkevm_successful_mcopy_bbf = zkevm_mcopy_bbf<Field, Stage, false>;

    template<typename Field, GenerationStage Stage>
    using zkevm_failed_mcopy_bbf = zkevm_mcopy_bbf<Field, Stage, true>;

    template<typename Field>
    using zkevm_error_mcopy_operation =
        zkevm_common::mode_component_opcode<opcode_abstract<Field>, zkevm_failed_mcopy_bbf, 3, bool>;

    template<typename FieldType>
    class zkevm_mcopy_operation
        : public zkevm_common::component_opcode<opcode_abstract<FieldType>, zkevm_successful_mcopy_bbf, 2> { };
}    // namespace nil::blueprint::bbf::zkevm_small_field
