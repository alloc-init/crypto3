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
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <stdexcept>

#include <nil/blueprint/zkevm_bbf/small_field/opcodes/base_cost_stack_push.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename FieldType, GenerationStage stage>
    class zkevm_codesize_bbf : generic_component<FieldType, stage> {
        using typename generic_component<FieldType, stage>::context_type;
        using generic_component<FieldType, stage>::allocate;
        using generic_component<FieldType, stage>::constrain;
        using generic_component<FieldType, stage>::lookup;
        using typename generic_component<FieldType, stage>::TYPE;

    public:
        zkevm_codesize_bbf(context_type &context, const opcode_input_type<FieldType, stage> &state) :
            generic_component<FieldType, stage>(context, false) {
            constexpr std::size_t limb_base = 1 << 16;
            using integral_type = typename FieldType::integral_type;
            const integral_type field_limit = FieldType::modulus - 1u;
            const integral_type limb_limit = std::numeric_limits<std::uint32_t>::max();
            const auto max_size = std::size_t(std::min(field_limit, limb_limit));
            const auto bound_low = max_size % limb_base;
            const auto bound_high = max_size / limb_base;

            std::array<TYPE, 16> value {};
            auto &low = value[15];
            auto &high = value[14];
            TYPE remaining_low, remaining_high, carry;
            if constexpr (stage == GenerationStage::assignment) {
                const auto size = state.bytecode_size();
                if (size > max_size) {
                    throw std::out_of_range("CODESIZE must fit in the zkEVM field and two 16-bit limbs");
                }
                const auto remaining = max_size - size;
                low = size % limb_base;
                high = size / limb_base;
                remaining_low = remaining % limb_base;
                remaining_high = remaining / limb_base;
                carry = size % limb_base > bound_low;
            }

            allocate(low, 0, 0);
            allocate(high, 1, 0);
            allocate(remaining_low, 2, 0);
            allocate(remaining_high, 3, 0);
            allocate(carry, 4, 0);

            // Bound the limbs before reconstructing the header length in one field element.
            constrain(carry * (carry - 1));
            constrain(low + remaining_low - bound_low - carry * limb_base);
            constrain(high + remaining_high + carry - bound_high);

            if constexpr (stage == GenerationStage::constraints) {
                lookup({TYPE(1), TYPE(0), low + high * limb_base, TYPE(0), state.bytecode_id(0)}, "zkevm_bytecode");
            }

            auto push_context = context.subcontext({5, 6, 7, 8, 9}, 0, 1);
            zkevm_base_cost_stack_push<FieldType, stage> push(push_context, state, value);
        }
    };

    template<typename FieldType>
    class zkevm_codesize_operation : public opcode_abstract<FieldType> {
    public:
        std::size_t rows_amount() override {
            return 1;
        }

        void fill_context(typename generic_component<FieldType, GenerationStage::assignment>::context_type &context,
                          const opcode_input_type<FieldType, GenerationStage::assignment> &current_state) override {
            zkevm_codesize_bbf<FieldType, GenerationStage::assignment> opcode(context, current_state);
        }

        void fill_context(typename generic_component<FieldType, GenerationStage::constraints>::context_type &context,
                          const opcode_input_type<FieldType, GenerationStage::constraints> &current_state) override {
            zkevm_codesize_bbf<FieldType, GenerationStage::constraints> opcode(context, current_state);
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_small_field
