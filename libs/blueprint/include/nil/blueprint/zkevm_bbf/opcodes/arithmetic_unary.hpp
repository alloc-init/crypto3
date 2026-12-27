//---------------------------------------------------------------------------//
// Copyright (c) 2024 Alexey Yashunsky <a.yashunsky@nil.foundation>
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

#include <nil/blueprint/zkevm_bbf/opcodes/arithmetic_transition.hpp>

namespace nil::blueprint::bbf::zkevm_common {
    template<typename Field, GenerationStage Stage, class State, class StackLookup, bool StoreResultLimbs>
    class bitwise_not : generic_component<Field, Stage> {
        using base = generic_component<Field, Stage>;

    public:
        using typename base::TYPE;
        bitwise_not(typename base::context_type &ctx, const State &state) : base(ctx, false) {
            std::vector<TYPE> input(16), result(16);
            if constexpr (Stage == GenerationStage::assignment) {
                const auto limbs = w_to_16(state.stack_top());
                std::copy(limbs.begin(), limbs.end(), input.begin());
            }
            for (std::size_t i = 0; i < input.size(); ++i) {
                this->allocate(input[i], i, 0);
                result[i] = 0xffff - input[i];
                if constexpr (StoreResultLimbs)
                    this->allocate(result[i], 16 + i, 0);
            }
            if constexpr (Stage == GenerationStage::constraints) {
                arithmetic_transition(ctx, state, 0, zkevm_opcode::NOT);
                const auto call = state.call_id(0), slot = state.stack_size(0) - 1, counter = state.rw_counter(0);
                this->lookup(StackLookup::row(call, slot, counter, TYPE(0), input), StackLookup::table_name);
                this->lookup(StackLookup::row(call, slot, counter + 1, TYPE(1), result), StackLookup::table_name);
            }
        }
    };

    template<typename Field, GenerationStage Stage, class State, class StackLookup>
    class is_zero : generic_component<Field, Stage> {
        using base = generic_component<Field, Stage>;
        static_assert(Field::modulus_bits > 20, "ISZERO sums sixteen U16 limbs");

    public:
        using typename base::TYPE;
        is_zero(typename base::context_type &ctx, const State &state) : base(ctx, false) {
            std::vector<TYPE> input(16);
            TYPE sum, inverse, result, sum_expression;
            if constexpr (Stage == GenerationStage::assignment) {
                const auto limbs = w_to_16(state.stack_top());
                std::copy(limbs.begin(), limbs.end(), input.begin());
                for (const auto &limb : input)
                    sum += limb;
                inverse = sum.is_zero() ? 0 : sum.inversed();
                result = 1 - sum * inverse;
            }
            for (std::size_t i = 0; i < input.size(); ++i) {
                this->allocate(input[i], i, 0);
                sum_expression += input[i];
            }
            this->allocate(sum, 32, 0);
            this->allocate(inverse, 33, 0);
            this->allocate(result, 34, 0);
            this->constrain(sum_expression - sum);
            this->constrain(result + sum * inverse - 1);
            this->constrain(result * sum);
            if constexpr (Stage == GenerationStage::constraints) {
                arithmetic_transition(ctx, state, 0, zkevm_opcode::ISZERO);
                const auto call = state.call_id(0), slot = state.stack_size(0) - 1, counter = state.rw_counter(0);
                this->lookup(StackLookup::row(call, slot, counter, TYPE(0), input), StackLookup::table_name);
                this->lookup(StackLookup::scalar_row(call, slot, counter + 1, TYPE(1), result),
                             StackLookup::table_name);
            }
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_common
