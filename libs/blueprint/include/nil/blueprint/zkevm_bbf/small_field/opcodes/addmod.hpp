//---------------------------------------------------------------------------//
// Copyright (c) 2024 Alexey Yashunsky <a.yashunsky@nil.foundation>
// Copyright (c) 2025 Javier Silva <javier.silva@nil.foundation>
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

#include <nil/blueprint/zkevm_bbf/opcodes/arithmetic_words.hpp>

#include <nil/blueprint/zkevm_bbf/opcodes/arithmetic_transition.hpp>

#include <cstddef>
#include <numeric>
#include <vector>

#include <nil/blueprint/zkevm_bbf/small_field/opcodes/abstract_opcode.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/word_limb_arithmetic.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/rw_256.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename FieldType, GenerationStage stage>
    class zkevm_addmod_bbf : public generic_component<FieldType, stage> {
        using generic_component<FieldType, stage>::allocate;
        using generic_component<FieldType, stage>::constrain;
        using generic_component<FieldType, stage>::lookup;

    public:
        using typename generic_component<FieldType, stage>::TYPE;
        using typename generic_component<FieldType, stage>::context_type;
        static constexpr std::size_t rows = 6;
        std::vector<TYPE> res;

    private:
        using chunks = std::vector<TYPE>;
        static constexpr std::size_t limbs = 16;
        static constexpr std::size_t bytes = 2 * limbs;
        static constexpr std::size_t base = 1u << 16;
        static_assert(FieldType::modulus > (1u << 29), "ADDMOD requires a field larger than 2^29");

        void allocate_chunks(chunks &values, std::size_t column, std::size_t row) {
            for (std::size_t i = 0; i < values.size(); ++i) {
                allocate(values[i], column + i, row);
            }
        }

    public:
        zkevm_addmod_bbf(context_type &context, const opcode_input_type<FieldType, stage> &state,
                         bool make_links = true) : generic_component<FieldType, stage>(context, false), res(limbs) {
            chunks a(limbs), b(limbs), modulus(limbs), difference(limbs), sum(limbs);
            chunks quotient_bytes(bytes + 1), divisor_bytes(bytes);
            if constexpr (stage == GenerationStage::assignment) {
                const auto a_word = state.stack_top();
                const auto b_word = state.stack_top(1);
                const auto modulus_word = state.stack_top(2);
                // Modulo one also yields the required EVM result for a zero modulus.
                const auto divisor = modulus_word.is_zero() ? zkevm_word_type(1) : modulus_word;
                using wide_word = zkevm_common::sum_word;
                const wide_word wide_sum = zkevm_common::full_word_sum(a_word, b_word);
                const auto [quotient, full_remainder] = zkevm_common::divide_for_witness(wide_sum, divisor);
                const zkevm_word_type remainder(full_remainder);

                a = zkevm_word_to_field_element<FieldType>(a_word);
                b = zkevm_word_to_field_element<FieldType>(b_word);
                modulus = zkevm_word_to_field_element<FieldType>(modulus_word);
                difference = zkevm_word_to_field_element<FieldType>(divisor - remainder - 1);
                res = zkevm_word_to_field_element<FieldType>(remainder);
                divisor_bytes = zkevm_word_to_field_element_flexible<FieldType>(divisor, bytes, 8);
                quotient_bytes = zkevm_word_to_field_element_flexible<FieldType>(zkevm_word_type(quotient), bytes, 8);
                quotient_bytes.push_back(quotient >> 256);
            }

            // The first sixteen opcode columns range-check a, b and the low sum limbs.
            allocate_chunks(a, 0, 0);
            allocate_chunks(b, 0, 1);
            TYPE previous_carry = 0;
            for (std::size_t i = 0; i < limbs; ++i) {
                TYPE total = a[i] + b[i] + previous_carry;
                TYPE carry;
                if constexpr (stage == GenerationStage::assignment) {
                    sum[i] = total.to_integral() % base;
                    carry = total.to_integral() / base;
                }
                allocate(sum[i], i, 2);
                allocate(carry, limbs + i, 1);
                constrain(carry * (carry - 1));
                constrain(total - sum[i] - base * carry);
                previous_carry = carry;
            }
            TYPE sum_high = previous_carry;
            allocate(sum_high, 49, 2);

            allocate_chunks(quotient_bytes, limbs, 2);
            allocate_chunks(divisor_bytes, limbs, 3);
            for (std::size_t i = 0; i < bytes; ++i) {
                lookup(quotient_bytes[i], "byte_range_table/full");
                lookup(divisor_bytes[i], "byte_range_table/full");
            }
            constrain(quotient_bytes.back() * (quotient_bytes.back() - 1));
            allocate_chunks(res, 0, 3);

            // Match all 33 limbs of quotient * divisor + remainder to the 257-bit sum.
            // Each coefficient has at most 32 byte products at either weight (1 or 256).
            previous_carry = 0;
            for (std::size_t i = 0; i <= 2 * limbs; ++i) {
                TYPE coefficient = detail::byte_product_limb(quotient_bytes, divisor_bytes, i) + previous_carry;
                if (i < limbs) {
                    coefficient += res[i] - sum[i];
                } else if (i == limbs) {
                    coefficient -= sum_high;
                }
                TYPE carry = 0;
                if (i < 2 * limbs) {
                    if constexpr (stage == GenerationStage::assignment) {
                        carry = coefficient.to_integral() / base;
                    }
                    if (i < limbs) {
                        allocate(carry, i, 4);
                    } else {
                        allocate(carry, 48 + i - limbs, 3);
                        lookup(carry, "chunk_16_bits/full");
                    }
                    // With a 16-bit carry, this lookup bounds it to 13 bits.
                    lookup(8 * carry, "chunk_16_bits/full");
                }
                constrain(coefficient - base * carry);
                previous_carry = carry;
            }

            allocate_chunks(modulus, limbs, 4);
            for (const auto &limb : modulus) {
                lookup(limb, "chunk_16_bits/full");
            }
            const TYPE modulus_sum = std::accumulate(modulus.begin(), modulus.end(), TYPE(0));
            TYPE inverse;
            if constexpr (stage == GenerationStage::assignment) {
                inverse = modulus_sum.is_zero() ? TYPE(0) : modulus_sum.inversed();
            }
            allocate(inverse, 32, 4);
            TYPE nonzero = modulus_sum * inverse;
            allocate(nonzero, 33, 4);
            constrain(modulus_sum * (1 - nonzero));

            // difference = divisor - remainder - 1. Its final carry must vanish.
            constexpr std::size_t last = rows - 1;
            allocate_chunks(difference, 0, last);
            previous_carry = 1;
            for (std::size_t i = 0; i < limbs; ++i) {
                const TYPE divisor_limb = detail::byte_limb(divisor_bytes, i);
                TYPE expected_divisor = modulus[i];
                if (i == 0) {
                    expected_divisor += 1 - nonzero;
                }
                constrain(divisor_limb - expected_divisor);
                const TYPE total = res[i] + difference[i] + previous_carry;
                TYPE carry = 0;
                if (i + 1 < limbs) {
                    if constexpr (stage == GenerationStage::assignment) {
                        carry = total.to_integral() / base;
                    }
                    allocate(carry, limbs + i, last);
                    constrain(carry * (carry - 1));
                }
                constrain(total - divisor_limb - base * carry);
                previous_carry = carry;
            }

            if constexpr (stage == GenerationStage::constraints) {
                zkevm_common::arithmetic_transition(context, state, last, zkevm_opcode::ADDMOD,
                                                    /* next_memory_first = */ true);
                constrain(state.call_id_next() - state.call_id(last));
                constrain(state.bytecode_id_next() - state.bytecode_id(last));

                using rw = rw_256_table<FieldType, stage>;
                lookup(rw::stack_16_bit_lookup_reversed(state.call_id(0), state.stack_size(0) - 1, state.rw_counter(0),
                                                        TYPE(0), a),
                       "zkevm_rw_256");
                lookup(rw::stack_16_bit_lookup_reversed(state.call_id(1), state.stack_size(1) - 2,
                                                        state.rw_counter(1) + 1, TYPE(0), b),
                       "zkevm_rw_256");
                lookup(rw::stack_16_bit_lookup_reversed(state.call_id(4), state.stack_size(4) - 3,
                                                        state.rw_counter(4) + 2, TYPE(0), modulus),
                       "zkevm_rw_256");
                lookup(rw::stack_16_bit_lookup_reversed(state.call_id(3), state.stack_size(3) - 3,
                                                        state.rw_counter(3) + 3, TYPE(1), res),
                       "zkevm_rw_256");
            }
        }
    };
    template<typename FieldType>
    using zkevm_addmod_operation =
        zkevm_common::component_opcode<opcode_abstract<FieldType>, zkevm_addmod_bbf,
                                       zkevm_addmod_bbf<FieldType, GenerationStage::assignment>::rows>;
}    // namespace nil::blueprint::bbf::zkevm_small_field
