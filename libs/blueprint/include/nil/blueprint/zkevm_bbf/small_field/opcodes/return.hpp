//---------------------------------------------------------------------------//
// Copyright (c) 2024 Elena Tatuzova <e.tatuzova@nil.foundation>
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

#include <nil/blueprint/zkevm_bbf/opcodes/halt.hpp>
#include <nil/blueprint/zkevm_bbf/opcodes/memory_slice.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/context_layout.hpp>

#include <cstddef>
#include <string>
#include <utility>
#include <vector>

#include <nil/blueprint/zkevm_bbf/small_field/opcodes/abstract_opcode.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/max_30.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/memory_cost.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/return_data.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/word_size.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/rw_256.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename FieldType, GenerationStage stage, bool Reverted>
    class zkevm_return_bbf : public generic_component<FieldType, stage> {
        using base = generic_component<FieldType, stage>;
        using typename base::context_type;

        static constexpr std::size_t limb_base = 1u << 16;
        static constexpr std::size_t max_memory_words = MAX_ZKEVM_MEMORY_SIZE / 32;

    public:
        using base::allocate;
        using base::constrain;
        using base::lookup;
        using typename base::TYPE;

        zkevm_return_bbf(context_type &context, const opcode_input_type<FieldType, stage> &state,
                         const std::string &copy_table_name) : base(context, false) {
            using ReturnData = return_data<FieldType, stage, MAX_ZKEVM_MEMORY_SIZE>;
            using MemoryCost = memory_cost<FieldType, stage>;

            typename ReturnData::input_type data_input {};
            TYPE current_words, current_words_gap_low, current_words_gap_high, stack_after_pop;
            using layout = context_word_layout<FieldType, stage>;
            TYPE rollback_count = 0;
            if constexpr (stage == GenerationStage::assignment) {
                current_words = (state.memory_size() + 31) / 32;
                const TYPE current_words_gap = max_memory_words - current_words;
                current_words_gap_low = current_words_gap.to_integral() % limb_base;
                current_words_gap_high = current_words_gap.to_integral() / limb_base;
                stack_after_pop = TYPE(state.stack_size()) - 2;
            }
            zkevm_common::allocate_slice_words<FieldType, stage>(*this, data_input, state);
            auto dc = context.subcontext({26, 27, 28}, 0, 1);
            const zkevm_common::frame_depth<FieldType, stage> frame(dc, state);
            allocate(current_words, 16, 0);
            allocate(current_words_gap_low, 17, 0);
            allocate(current_words_gap_high, 18, 0);
            allocate(stack_after_pop, 25, 0);
            lookup(current_words_gap_low, "chunk_16_bits/full");
            lookup(current_words_gap_high, "chunk_16_bits/full");
            lookup(TYPE(max_memory_words / limb_base) - current_words_gap_high, "chunk_16_bits/full");
            constrain(current_words + current_words_gap_low + limb_base * current_words_gap_high - max_memory_words);
            lookup(stack_after_pop, "chunk_16_bits/full");
            lookup(TYPE(1022) - stack_after_pop, "chunk_16_bits/full");
            TYPE rw_before;
            if constexpr (stage == GenerationStage::assignment) {
                data_input.call_id = state.call_id();
                rw_before = state.rw_counter();
            } else {
                data_input.call_id = state.call_id(1);
                rw_before = state.rw_counter(1);
            }

            if constexpr (Reverted) {
                auto rc = context.subcontext({29, 30, 31, 32, 33, 34}, 0, 1);
                const zkevm_common::frame_rollback<FieldType, stage, layout> rollback(rc, state, data_input.call_id,
                                                                                      rw_before);
                rollback_count = rollback.count;
            }

            data_input.memory_rw_counter = rw_before + 2 + rollback_count;
            auto data_context = context.subcontext({16, 17, 18, 19, 20, 21, 22}, 1, 1);
            const ReturnData data(data_context, data_input, copy_table_name);

            auto words_context = context.subcontext({23, 24, 25}, 1, 1);
            const word_size<FieldType, stage> required_words(words_context, data.memory_offset + data.length);
            range_check_chip_columns(words_context, 1, 2);
            TYPE required_words_low, required_words_high;
            if constexpr (stage == GenerationStage::assignment) {
                required_words_low = required_words.size.to_integral() % limb_base;
                required_words_high = required_words.size.to_integral() / limb_base;
            }
            allocate(required_words_low, 35, 0);
            allocate(required_words_high, 36, 0);
            lookup(required_words_low, "chunk_16_bits/full");
            lookup(required_words_high, "chunk_16_bits/full");
            lookup(TYPE(max_memory_words / limb_base) - required_words_high, "chunk_16_bits/full");
            constrain(required_words.size - required_words_low - limb_base * required_words_high);

            auto max_context = context.subcontext({26, 27, 28, 29, 30, 31}, 1, 1);
            const max_30<FieldType, stage> expanded_words(max_context, current_words, required_words.size);
            range_check_chip_columns(max_context, 0, 3);
            TYPE next_words = expanded_words.max;
            allocate(next_words, 32, 1);
            constrain(next_words - expanded_words.max);

            auto old_cost_context = context.subcontext({19, 20, 21, 22, 23, 24}, 0, 1);
            const MemoryCost old_cost(old_cost_context, current_words);
            range_check_chip_columns(old_cost_context, 0, MemoryCost::range_checked_witness_amount());

            auto new_cost_context = context.subcontext({33, 34, 35, 36, 37, 38}, 1, 1);
            const MemoryCost new_cost(new_cost_context, next_words);
            range_check_chip_columns(new_cost_context, 0, MemoryCost::range_checked_witness_amount());

            TYPE gas_left_low, gas_left_high;
            if constexpr (stage == GenerationStage::assignment) {
                const TYPE gas_left = TYPE(state.gas()) + old_cost.cost - new_cost.cost;
                gas_left_low = gas_left.to_integral() % limb_base;
                gas_left_high = gas_left.to_integral() / limb_base;
            }
            allocate(gas_left_low, 39, 1);
            allocate(gas_left_high, 40, 1);
            lookup(gas_left_low, "chunk_16_bits/full");
            lookup(gas_left_high, "chunk_16_bits/full");
            constexpr std::size_t max_gas_high = (MAX_ZKEVM_GAS_BOUND - 1) / limb_base;
            lookup(TYPE(max_gas_high) - gas_left_high, "chunk_16_bits/full");

            if constexpr (stage == GenerationStage::constraints) {
                const auto &call_id = data_input.call_id;
                zkevm_common::read_slice_words<layout>(*this, data_input, call_id, state.stack_size(1), rw_before);
                zkevm_common::return_metadata<Reverted, layout>(*this, call_id, frame.depth, data_input.stack_length);

                constrain(state.call_id(0) - call_id);
                constrain(state.memory_size(1) - current_words);
                constrain(state.stack_size(1) - stack_after_pop - 2);
                zkevm_common::finish_frame(context, state, 1, frame.nested, stack_after_pop, next_words);
                constrain(state.bytecode_id_next() - state.bytecode_id(1));
                constrain(state.gas_next() - gas_left_low - limb_base * gas_left_high);
                constrain(state.gas(1) - state.gas_next() - new_cost.cost + old_cost.cost);
                constrain(state.rw_counter_next() - data_input.memory_rw_counter - 2 * data.length);
            }
        }

    private:
        void range_check_chip_columns(context_type &chip, std::size_t start, std::size_t count) {
            if constexpr (stage == GenerationStage::constraints) {
                using var = typename context_type::var;
                for (std::size_t i = start; i < start + count; ++i) {
                    const auto column = chip.get_col(i, column_type::witness);
                    lookup(TYPE(var(column, chip.get_row(0), false, var::column_type::witness)), "chunk_16_bits/full");
                }
            }
        }
    };

    template<typename FieldType, bool Reverted = false>
    class zkevm_return_operation : public opcode_abstract<FieldType> {
    public:
        explicit zkevm_return_operation(std::string copy_table_name = "zkevm_call_copy") :
            copy_table_name(std::move(copy_table_name)) {
        }

        void fill_context(typename generic_component<FieldType, GenerationStage::assignment>::context_type &context,
                          const opcode_input_type<FieldType, GenerationStage::assignment> &state) override {
            zkevm_return_bbf<FieldType, GenerationStage::assignment, Reverted> opcode(context, state, copy_table_name);
        }

        void fill_context(typename generic_component<FieldType, GenerationStage::constraints>::context_type &context,
                          const opcode_input_type<FieldType, GenerationStage::constraints> &state) override {
            zkevm_return_bbf<FieldType, GenerationStage::constraints, Reverted> opcode(context, state, copy_table_name);
        }

        std::size_t rows_amount() override {
            return 2;
        }

    private:
        std::string copy_table_name;
    };
}    // namespace nil::blueprint::bbf::zkevm_small_field
