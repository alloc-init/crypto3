//---------------------------------------------------------------------------//
// Copyright (c) 2024 Antoine Cyr <antoinecyr@nil.foundation>
//
// MIT License
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.
//---------------------------------------------------------------------------//

#pragma once

#include <nil/blueprint/zkevm_bbf/opcodes/one_row.hpp>

#include <nil/blueprint/zkevm_bbf/opcodes/memory_access.hpp>

#include <array>
#include <cstddef>

#include <nil/blueprint/zkevm_bbf/small_field/opcodes/abstract_opcode.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/call_frame.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/last_return_data.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/memory_expansion.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/return_data.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/rw_256.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename FieldType, GenerationStage stage>
    class zkevm_returndatacopy_bbf : public generic_component<FieldType, stage> {
        using base = generic_component<FieldType, stage>;
        using base::allocate;
        using base::constrain;
        using base::lookup;
        using typename base::context_type;

        static constexpr std::size_t limb_base = 1u << 16;
        static constexpr std::size_t max_high = (MAX_ZKEVM_MEMORY_SIZE - 1) / limb_base;

    public:
        using typename base::TYPE;

        zkevm_returndatacopy_bbf(context_type &context, const opcode_input_type<FieldType, stage> &state) :
            base(context, false) {
            using Range = bounded_memory_range<FieldType, stage, MAX_ZKEVM_MEMORY_SIZE>;
            using RW = rw_256_table<FieldType, stage>;

            typename Range::input_type input {};
            std::array<TYPE, 16> source {};
            TYPE current_words {}, stack_after_pop {}, call_id {}, rw_counter {};
            if constexpr (stage == GenerationStage::assignment) {
                const auto destination_limbs = w_to_16(state.stack_top());
                const auto source_limbs = w_to_16(state.stack_top(1));
                const auto length_limbs = w_to_16(state.stack_top(2));
                for (std::size_t i = 0; i < source.size(); ++i) {
                    input.stack_offset[i] = destination_limbs[i];
                    source[i] = source_limbs[i];
                    input.stack_length[i] = length_limbs[i];
                }
                current_words = (state.memory_size() + 31) / 32;
                stack_after_pop = state.stack_size() - 3;
                call_id = state.call_id();
                rw_counter = state.rw_counter();
            } else {
                call_id = state.call_id(1);
                rw_counter = state.rw_counter(1);
            }

            TYPE source_upper {};
            for (std::size_t i = 0; i < source.size(); ++i) {
                allocate(input.stack_offset[i], i, 0);
                allocate(source[i], 16 + i, 0);
                allocate(input.stack_length[i], i, 1);
                lookup(source[i], "chunk_16_bits/full");
                if (i < 14) {
                    source_upper += source[i];
                }
            }
            constrain(source_upper);
            lookup(TYPE(max_high) - source[14], "chunk_16_bits/full");
            const TYPE source_offset = source[14] * limb_base + source[15];

            allocate(current_words, 32, 0);
            allocate(stack_after_pop, 33, 0);
            lookup(stack_after_pop, "chunk_16_bits/full");
            lookup(TYPE(1021) - stack_after_pop, "chunk_16_bits/full");

            auto range_context = context.subcontext({16, 17, 18, 19, 20, 21, 22}, 1, 1);
            const Range memory_range(range_context, input);
            auto child_context = context.subcontext({36, 37, 38, 39, 40, 41}, 0, 1);
            const last_return_data<FieldType, stage> child(child_context, state, call_id, rw_counter + 3);

            // The source is checked even when the copy length is zero.
            TYPE gap_low {}, gap_high {};
            if constexpr (stage == GenerationStage::assignment) {
                const TYPE gap = child.size - source_offset - memory_range.length;
                gap_low = gap.to_integral() % limb_base;
                gap_high = gap.to_integral() / limb_base;
            }
            allocate(gap_low, 34, 0);
            allocate(gap_high, 35, 0);
            lookup(gap_low, "chunk_16_bits/full");
            lookup(gap_high, "chunk_16_bits/full");
            lookup(TYPE(max_high) - gap_high, "chunk_16_bits/full");
            constrain(child.size - source_offset - memory_range.length - gap_low - limb_base * gap_high);

            auto expansion_context = context.subcontext({23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38,
                                                         39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53},
                                                        1, 1);
            const memory_expansion<FieldType, stage> expansion(expansion_context, current_words,
                                                               memory_range.memory_offset + memory_range.length,
                                                               memory_range.length);
            TYPE gas_cost = zkevm_common::memory_copy_cost(expansion.length_words, expansion.cost);
            allocate(gas_cost, 54, 1);

            if constexpr (stage == GenerationStage::constraints) {
                lookup(RW::stack_16_bit_lookup(call_id, stack_after_pop + 2, rw_counter, TYPE(0), input.stack_offset),
                       "zkevm_rw_256");
                lookup(RW::stack_16_bit_lookup(call_id, stack_after_pop + 1, rw_counter + 1, TYPE(0), source),
                       "zkevm_rw_256");
                lookup(RW::stack_16_bit_lookup(call_id, stack_after_pop, rw_counter + 2, TYPE(0), input.stack_length),
                       "zkevm_rw_256");

                const TYPE first_read = rw_counter + 4;
                lookup(frame_copy_tuple<FieldType, stage>(copy_operand_type::returndata, child.child_id, source_offset,
                                                          first_read, copy_operand_type::memory, call_id,
                                                          memory_range.memory_offset, first_read + memory_range.length,
                                                          memory_range.length, memory_range.has_data),
                       "zkevm_call_copy");

                constrain(state.memory_size(1) - current_words);
                constrain(state.stack_size(1) - stack_after_pop - 3);
                constrain(state.pc_next() - state.pc(1) - 1);
                constrain(state.stack_size_next() - stack_after_pop);
                constrain(state.memory_size_next() - expansion.next_words);
                constrain(state.rw_counter_next() - first_read - 2 * memory_range.length);
                constrain(state.gas(1) - state.gas_next() - gas_cost);
            }
        }
    };

    template<typename FieldType>
    class zkevm_returndatacopy_operation
        : public zkevm_common::component_opcode<opcode_abstract<FieldType>, zkevm_returndatacopy_bbf, 2> { };
}    // namespace nil::blueprint::bbf::zkevm_small_field
