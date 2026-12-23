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

#include <algorithm>
#include <cstddef>
#include <vector>
#include <nil/blueprint/bbf/generic.hpp>
#include <nil/blueprint/zkevm_bbf/types/zkevm_state.hpp>
#include <nil/blueprint/zkevm_bbf/types/zkevm_word.hpp>

namespace nil::blueprint::bbf::zkevm_common {
    // Words are sixteen high-to-low uint16 limbs. StackLookup encodes these
    // into the read/write table columns selected by the executor.
    template<typename Field, GenerationStage Stage, class Input, class StackLookup>
    class duplicate_stack_word : generic_component<Field, Stage> {
        using base = generic_component<Field, Stage>;
        using typename base::context_type;

    public:
        using typename base::TYPE;

        duplicate_stack_word(context_type &context, const Input &state, std::size_t depth) : base(context, false) {
            std::vector<TYPE> word(16);
            if constexpr (Stage == GenerationStage::assignment) {
                const auto limbs = w_to_16(state.stack_top(depth - 1));
                std::copy(limbs.begin(), limbs.end(), word.begin());
            }
            for (std::size_t i = 0; i < word.size(); ++i)
                this->allocate(word[i], i, 0);

            if constexpr (Stage == GenerationStage::constraints) {
                this->constrain(state.pc_next() - state.pc(0) - 1);
                this->constrain(state.gas(0) - state.gas_next() - 3);
                this->constrain(state.stack_size_next() - state.stack_size(0) - 1);
                this->constrain(state.memory_size(0) - state.memory_size_next());
                this->constrain(state.rw_counter_next() - state.rw_counter(0) - 2);

                const auto call = state.call_id(0), stack_size = state.stack_size(0), counter = state.rw_counter(0);
                this->lookup(StackLookup::row(call, stack_size - depth, counter, TYPE(0), word),
                             StackLookup::table_name);
                this->lookup(StackLookup::row(call, stack_size, counter + 1, TYPE(1), word), StackLookup::table_name);
            }
        }
    };

    template<typename Field, GenerationStage Stage, class Input, class StackLookup>
    class swap_stack_words : generic_component<Field, Stage> {
        using base = generic_component<Field, Stage>;
        using typename base::context_type;

    public:
        using typename base::TYPE;

        swap_stack_words(context_type &context, const Input &state, std::size_t depth) : base(context, false) {
            std::vector<TYPE> top(16), other(16);
            if constexpr (Stage == GenerationStage::assignment) {
                const auto a = w_to_16(state.stack_top()), b = w_to_16(state.stack_top(depth));
                std::copy(a.begin(), a.end(), top.begin());
                std::copy(b.begin(), b.end(), other.begin());
            }
            for (std::size_t i = 0; i < top.size(); ++i) {
                this->allocate(top[i], i, 0);
                this->allocate(other[i], i + 16, 0);
            }
            if constexpr (Stage == GenerationStage::constraints) {
                this->constrain(state.pc_next() - state.pc(0) - 1);
                this->constrain(state.gas(0) - state.gas_next() - 3);
                this->constrain(state.stack_size_next() - state.stack_size(0));
                this->constrain(state.memory_size(0) - state.memory_size_next());
                this->constrain(state.rw_counter_next() - state.rw_counter(0) - 4);

                const auto call = state.call_id(0), stack_size = state.stack_size(0), counter = state.rw_counter(0);
                const TYPE top_slot = stack_size - 1, other_slot = stack_size - depth - 1;
                this->lookup(StackLookup::row(call, top_slot, counter, TYPE(0), top), StackLookup::table_name);
                this->lookup(StackLookup::row(call, other_slot, counter + 1, TYPE(0), other), StackLookup::table_name);
                this->lookup(StackLookup::row(call, other_slot, counter + 2, TYPE(1), top), StackLookup::table_name);
                this->lookup(StackLookup::row(call, top_slot, counter + 3, TYPE(1), other), StackLookup::table_name);
            }
        }
    };

    template<class OpcodeBase, template<typename, GenerationStage> class Component>
    class indexed_stack_operation : public OpcodeBase {
        using Field = typename OpcodeBase::field_type;

    public:
        indexed_stack_operation(std::size_t depth) : x(depth) {
        }

        void fill_context(typename generic_component<Field, GenerationStage::assignment>::context_type &ctx,
                          const zkevm_state &state) override {
            Component<Field, GenerationStage::assignment> component(ctx, state, x);
        }
        void fill_context(typename generic_component<Field, GenerationStage::constraints>::context_type &ctx,
                          const typename OpcodeBase::state_view &state) override {
            Component<Field, GenerationStage::constraints> component(ctx, state, x);
        }
        std::size_t rows_amount() override {
            return 1;
        }

    protected:
        std::size_t x;
    };
}    // namespace nil::blueprint::bbf::zkevm_common
