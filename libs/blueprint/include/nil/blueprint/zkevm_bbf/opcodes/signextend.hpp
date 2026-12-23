//---------------------------------------------------------------------------//
// Copyright (c) 2025 Alexey Yashunsky <a.yashunsky@nil.foundation>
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

#include <vector>

#include <nil/blueprint/bbf/generic.hpp>
#include <nil/blueprint/zkevm_bbf/types/zkevm_word.hpp>

namespace nil::blueprint::bbf::zkevm_common {
    // All word limbs are little-endian. The host opcode supplies its own stack RW encoding.
    template<typename FieldType, GenerationStage stage, std::size_t GloballyCheckedColumns>
    class signextend_kernel : public generic_component<FieldType, stage> {
        static_assert(GloballyCheckedColumns == 16 || GloballyCheckedColumns == 32);
        // A U16 witness times 256 and the sum of fifteen U16 index limbs must not wrap.
        static_assert(FieldType::modulus_bits > 24, "SIGNEXTEND requires a base field larger than 2^24");
        using base = generic_component<FieldType, stage>;
        using base::allocate;
        using base::constrain;
        using base::lookup;
        static constexpr std::size_t chunk_amount = 16;

    public:
        using typename base::context_type;
        using typename base::TYPE;

        std::vector<TYPE> index_chunks, value_chunks, result_chunks;

        template<typename State>
        signextend_kernel(context_type &context, const State &current_state) :
            base(context, false), index_chunks(chunk_amount), value_chunks(chunk_amount), result_chunks(chunk_amount) {
            std::vector<TYPE> selector_inverse(chunk_amount);
            TYPE byte_index, upper_index_sum_inverse, parity, limb_index;
            TYPE high_byte, low_byte, sign_byte, sign_bit, biased_byte, transition_limb;

            if constexpr (stage == GenerationStage::assignment) {
                const auto index = current_state.stack_top();
                const auto value = current_state.stack_top(1);
                index_chunks = zkevm_word_to_field_element<FieldType>(index);
                value_chunks = zkevm_word_to_field_element<FieldType>(value);
                result_chunks = zkevm_word_to_field_element<FieldType>(sign_extend_word(index, value));

                const unsigned selected_index = index > 65535 ? 32 : static_cast<unsigned>(index);
                const unsigned selected_limb = selected_index / 2;
                const unsigned limb =
                    selected_limb < chunk_amount ? static_cast<unsigned>(value_chunks[selected_limb].to_integral()) : 0;
                byte_index = selected_index;
                parity = selected_index % 2;
                limb_index = selected_limb;
                low_byte = limb & 0xff;
                high_byte = limb >> 8;
                sign_byte = (selected_index % 2 == 0) ? low_byte : high_byte;
                sign_bit = sign_byte >= 128;

                for (std::size_t i = 0; i < chunk_amount; ++i) {
                    selector_inverse[i] = i == selected_limb ? 0 : (i - limb_index).inversed();
                }
            }

            // Row 0 has 16 index limbs, 16 input limbs and 16 inverse witnesses.
            // Row 1 has 16 output limbs and the byte-selection auxiliaries in columns 16–32.
            allocate(limb_index, 16, 1);
            for (std::size_t i = 0; i < chunk_amount; ++i) {
                allocate(index_chunks[i], i, 0);
                allocate(value_chunks[i], i + chunk_amount, 0);
                allocate(result_chunks[i], i, 1);
                allocate(selector_inverse[i], i + 2 * chunk_amount, 0);
                constrain((i - limb_index) * (1 - (i - limb_index) * selector_inverse[i]));
            }

            // Fifteen U16 limbs sum to less than 2^20 in either base field.
            TYPE upper_index_sum;
            for (std::size_t i = 1; i < chunk_amount; ++i) {
                upper_index_sum += index_chunks[i];
            }
            if constexpr (stage == GenerationStage::assignment) {
                upper_index_sum_inverse = upper_index_sum.is_zero() ? 0 : upper_index_sum.inversed();
            }
            allocate(upper_index_sum_inverse, 32, 1);
            constrain(upper_index_sum * (1 - upper_index_sum_inverse * upper_index_sum));

            // A nonzero upper limb selects the out-of-range byte index 32.
            allocate(byte_index, 17, 1);
            constrain(byte_index - index_chunks[0] * (1 - upper_index_sum * upper_index_sum_inverse) -
                      32 * upper_index_sum * upper_index_sum_inverse);
            allocate(parity, 18, 1);
            constrain(parity * (1 - parity));
            constrain(byte_index - parity - 2 * limb_index);
            TYPE twice_index = 2 * limb_index;
            allocate(twice_index, 19, 1);

            // The BN254 host U16-checks columns 0–31. Bounding each byte and its
            // multiple by 256 gives the byte bound without a separate lookup.
            allocate(high_byte, 20, 1);
            TYPE shifted_high = high_byte * 256;
            allocate(shifted_high, 21, 1);
            allocate(low_byte, 22, 1);
            TYPE shifted_low = low_byte * 256;
            allocate(shifted_low, 23, 1);

            TYPE selected_value;
            for (std::size_t i = 0; i < chunk_amount; ++i) {
                selected_value += value_chunks[i] * (1 - (i - limb_index) * selector_inverse[i]);
            }
            constrain(selected_value - high_byte * 256 - low_byte);
            allocate(sign_byte, 24, 1);
            constrain(sign_byte - (1 - parity) * low_byte - parity * high_byte);
            allocate(sign_bit, 25, 1);
            constrain(sign_bit * (1 - sign_bit));
            biased_byte = sign_byte + 128 - sign_bit * 256;
            allocate(biased_byte, 26, 1);
            TYPE shifted_biased_byte = biased_byte * 256;
            allocate(shifted_biased_byte, 27, 1);

            std::vector<TYPE> at_limb(chunk_amount), above_limb(chunk_amount);
            for (std::size_t i = 0; i < chunk_amount; ++i) {
                at_limb[i] = 1 - (i - limb_index) * selector_inverse[i];
                for (std::size_t j = i + 1; j < chunk_amount; ++j) {
                    above_limb[j] += at_limb[i];
                }
            }
            // An odd byte index keeps the whole selected limb. An even one replaces its high byte.
            transition_limb =
                parity * (high_byte * 256 + low_byte) + (1 - parity) * (sign_bit * 0xFF * 256 + sign_byte);
            allocate(transition_limb, 28, 1);
            for (std::size_t i = 0; i < chunk_amount; ++i) {
                constrain(result_chunks[i] - above_limb[i] * sign_bit * 0xFFFF - at_limb[i] * transition_limb -
                          (1 - above_limb[i] - at_limb[i]) * value_chunks[i]);
            }

            if constexpr (stage == GenerationStage::constraints) {
                constrain(current_state.pc_next() - current_state.pc(1) - 1);      // PC transition
                constrain(current_state.gas(1) - current_state.gas_next() - 5);    // GAS transition
                constrain(current_state.stack_size(1) - current_state.stack_size_next() -
                          1);                                                                  // stack_size transition
                constrain(current_state.memory_size(1) - current_state.memory_size_next());    // memory_size transition
                constrain(current_state.rw_counter_next() - current_state.rw_counter(1) -
                          3);    // rw_counter transition

                if constexpr (GloballyCheckedColumns == 16) {
                    // byte_index is U16. Bounding limb_index makes its decomposition
                    // an integer equation. The three byte bounds determine the selected sign bit.
                    lookup(limb_index, "chunk_16_bits/full");
                    lookup(high_byte, "byte_range_table/full");
                    lookup(low_byte, "byte_range_table/full");
                    lookup(biased_byte, "byte_range_table/full");
                }
            }
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_common
