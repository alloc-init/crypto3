//---------------------------------------------------------------------------//
// Copyright (c) 2024 Alexey Yashunsky <a.yashunsky@nil.foundation>
// Copyright (c) 2024 Antoine Cyr <antoine.cyr@nil.foundation>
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

#include <array>
#include <vector>
#include <nil/blueprint/zkevm_bbf/opcodes/arithmetic_transition.hpp>

namespace nil::blueprint::bbf::zkevm_common {
    // Requires a full 32-bit multiply-add and 32 globally U16-checked columns per row.
    template<typename Field, GenerationStage Stage, class State, class StackLookup, class Workspace, bool Left>
    class logical_word_shift : generic_component<Field, Stage> {
        using base = generic_component<Field, Stage>;
        static constexpr std::size_t limbs = 16;
        static constexpr unsigned radix = 65536;
        static_assert(Field::modulus_bits > 32 && Workspace::u16_columns >= 32);

    public:
        using typename base::TYPE;
        // Kept in little-endian order for callers which compose the result.
        std::vector<TYPE> res;
        logical_word_shift(typename base::context_type &ctx, const State &state) : base(ctx, false), res(limbs) {
            std::array<TYPE, limbs> value {}, amount {}, shifted {}, carry {}, low_selector {}, limb_selector {};
            TYPE high_byte {}, high_inverse {};
            if constexpr (Stage == GenerationStage::assignment) {
                const auto input = state.stack_top(1), distance = state.stack_top();
                value = w_to_16_le<TYPE>(input);
                amount = w_to_16_le<TYPE>(distance);
                const auto low = static_cast<unsigned>(distance & 255);
                const auto bits = low % 16;
                const auto words = low / 16;
                const auto factor = 1u << (Left ? bits : 16 - bits);
                low_selector[bits] = 1;
                limb_selector[words] = 1;
                high_byte = static_cast<unsigned>((distance >> 8) & 255);
                std::uint64_t c = 0;
                for (std::size_t i = 0; i < limbs; ++i) {
                    const auto v = static_cast<std::uint64_t>(value[i].to_integral()) * factor + c;
                    shifted[i] = v % radix;
                    c = v / radix;
                    carry[i] = c;
                }
                zkevm_word_type output = 0;
                if (distance < 256)
                    output = Left ? zkevm_word_type(input << low) : zkevm_word_type(input >> low);
                const auto output_limbs = w_to_16_le<TYPE>(output);
                std::copy(output_limbs.begin(), output_limbs.end(), res.begin());
            }

            TYPE low_count {}, limb_count {}, low_index {}, limb_index {}, factor {};
            for (std::size_t i = 0; i < limbs; ++i) {
                this->allocate(value[i], i, 0);
                this->allocate(amount[i], 16 + i, 0);
                this->allocate(res[i], i, 1);
                this->allocate(shifted[i], 16 + i, 1);
                this->allocate(carry[i], i, 2);
                this->allocate(low_selector[i], 32 + i, 0);
                this->allocate(limb_selector[i], 32 + i, 2);
                this->constrain(low_selector[i] * (low_selector[i] - 1));
                this->constrain(limb_selector[i] * (limb_selector[i] - 1));
                low_count += low_selector[i];
                limb_count += limb_selector[i];
                low_index += i * low_selector[i];
                limb_index += i * limb_selector[i];
                factor += (1u << (Left ? i : 16 - i)) * low_selector[i];
            }
            this->constrain(low_count - 1);
            this->constrain(limb_count - 1);
            this->allocate(factor, 32, 1);
            this->allocate(high_byte, 16, 2);
            TYPE high_complement = 255 - high_byte;
            this->allocate(high_complement, 17, 2);
            this->constrain(amount[0] - low_index - 16 * limb_index - 256 * high_byte);

            TYPE high_sum = high_byte;
            for (std::size_t i = 1; i < limbs; ++i)
                high_sum += amount[i];
            if constexpr (Stage == GenerationStage::assignment)
                high_inverse = high_sum.is_zero() ? 0 : high_sum.inversed();
            this->allocate(high_inverse, 34, 1);
            TYPE in_range = 1 - high_sum * high_inverse;
            this->allocate(in_range, 33, 1);
            this->constrain(in_range * high_sum);

            // Multiply by 2^k for SHL. For SHR multiply by 2^(16-k) and discard
            // one extra limb, including k=0. All products and bounded carries fit 32 bits.
            TYPE previous = 0;
            for (std::size_t i = 0; i < limbs; ++i) {
                this->constrain(value[i] * factor + previous - shifted[i] - radix * carry[i]);
                previous = carry[i];
                TYPE output {};
                for (std::size_t words = 0; words < limbs; ++words) {
                    if constexpr (Left) {
                        if (words <= i)
                            output += limb_selector[words] * shifted[i - words];
                    } else {
                        const auto source = i + words + 1;
                        if (source < limbs)
                            output += limb_selector[words] * shifted[source];
                        if (source == limbs)
                            output += limb_selector[words] * carry.back();
                    }
                }
                this->constrain(res[i] - in_range * output);
            }
            if constexpr (Stage == GenerationStage::constraints) {
                arithmetic_transition(ctx, state, Left ? 2 : 3, Left ? zkevm_opcode::SHL : zkevm_opcode::SHR);
                const auto bind = [&](const auto &word, std::size_t row, unsigned depth, unsigned delta, bool write) {
                    const std::vector<TYPE> big_endian(word.rbegin(), word.rend());
                    this->lookup(StackLookup::row(state.call_id(row), state.stack_size(row) - depth,
                                                  state.rw_counter(row) + delta, TYPE(write), big_endian),
                                 StackLookup::table_name);
                };
                bind(amount, Left ? 0 : 1, 1, 0, false);
                bind(value, 1, 2, 1, false);
                bind(res, Left ? 0 : 1, 2, 2, true);
            }
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_common
