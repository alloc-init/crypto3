//---------------------------------------------------------------------------//
// Copyright (c) 2024 Dmitrii Tabalin <d.tabalin@nil.foundation>
// Copyright (c) 2024 Alexey Yashunsky <a.yashunsky@nil.foundation>
// Copyright (c) 2024 Antoine Cyr <antoine.cyr@nil.foundation>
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

#include <nil/blueprint/zkevm_bbf/opcodes/arithmetic_words.hpp>

#include <nil/blueprint/zkevm_bbf/opcodes/arithmetic_transition.hpp>

#include <cstddef>
#include <numeric>
#include <vector>

#include <nil/blueprint/zkevm_bbf/small_field/opcodes/abstract_opcode.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/word_limb_arithmetic.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/rw_256.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename FieldType, GenerationStage stage, bool signed_arithmetic = false>
    class zkevm_div_mod_bbf : generic_component<FieldType, stage> {
    public:
        using typename generic_component<FieldType, stage>::context_type;
        using typename generic_component<FieldType, stage>::TYPE;

    private:
        using generic_component<FieldType, stage>::allocate;
        using generic_component<FieldType, stage>::constrain;
        using generic_component<FieldType, stage>::lookup;

        using chunks = std::vector<TYPE>;
        static constexpr std::size_t limb_count = 16;
        static constexpr std::size_t byte_count = 2 * limb_count;
        static constexpr std::size_t limb_base = 1 << 16;
        static_assert(FieldType::modulus > (1u << 29), "EVM division requires a field larger than 2^29");

        void allocate_chunks(chunks &values, std::size_t column, std::size_t row) {
            for (std::size_t i = 0; i < values.size(); ++i) {
                allocate(values[i], column + i, row);
            }
        }

        void constrain_signed_word(const chunks &word, const chunks &magnitude, const TYPE &negative, std::size_t row) {
            // word = (-1)^negative * magnitude modulo 2^256, with a binary carry at each limb.
            TYPE previous_carry = 0;
            for (std::size_t i = 0; i < limb_count; ++i) {
                TYPE sum = word[i] + (2 * negative - 1) * magnitude[i] + previous_carry;
                TYPE carry;
                if constexpr (stage == GenerationStage::assignment) {
                    carry = sum.to_integral() / limb_base;
                }
                allocate(carry, limb_count + i, row);
                constrain(carry * (carry - 1));
                constrain(sum - limb_base * carry);
                previous_carry = carry;
            }
        }

    public:
        static constexpr std::size_t rows = 9;

        chunks res;

        zkevm_div_mod_bbf(context_type &context, const opcode_input_type<FieldType, stage> &state, bool is_div) :
            generic_component<FieldType, stage>(context, false), res(limb_count) {
            chunks a(limb_count), b(limb_count), a_abs(limb_count), b_abs(limb_count);
            chunks quotient_bytes(byte_count), divisor_bytes(byte_count);
            chunks remainder(limb_count), difference(limb_count);
            TYPE a_negative, b_negative;

            if constexpr (stage == GenerationStage::assignment) {
                const auto dividend = state.stack_top();
                const auto divisor = state.stack_top(1);
                const auto parts = zkevm_common::divide_word(dividend, divisor, signed_arithmetic);
                const zkevm_word_type rem_difference =
                    divisor.is_zero() ? 0u : parts.divisor_magnitude - parts.remainder_magnitude - 1;

                a = zkevm_word_to_field_element<FieldType>(dividend);
                b = zkevm_word_to_field_element<FieldType>(divisor);
                a_abs = zkevm_word_to_field_element<FieldType>(parts.dividend_magnitude);
                b_abs = zkevm_word_to_field_element<FieldType>(parts.divisor_magnitude);
                quotient_bytes =
                    zkevm_word_to_field_element_flexible<FieldType>(parts.quotient_magnitude, byte_count, 8);
                divisor_bytes = zkevm_word_to_field_element_flexible<FieldType>(parts.divisor_magnitude, byte_count, 8);
                remainder = zkevm_word_to_field_element<FieldType>(parts.remainder_magnitude);
                difference = zkevm_word_to_field_element<FieldType>(rem_difference);
                a_negative = parts.dividend_negative;
                b_negative = parts.divisor_negative;

                res = zkevm_word_to_field_element<FieldType>(is_div ? parts.quotient : parts.evm_remainder);
            }

            // Rows 0–3 bind the stack words to their unsigned magnitudes.
            allocate_chunks(a, 0, 0);
            allocate_chunks(a_abs, 0, 1);
            allocate_chunks(b, 0, 2);
            allocate_chunks(b_abs, 0, 3);
            if constexpr (signed_arithmetic) {
                allocate(a_negative, 32, 1);
                allocate(b_negative, 32, 3);
                constrain(a_negative * (a_negative - 1));
                constrain(b_negative * (b_negative - 1));
                lookup(2 * (a.back() - (limb_base / 2) * a_negative), "chunk_16_bits/full");
                lookup(2 * (b.back() - (limb_base / 2) * b_negative), "chunk_16_bits/full");
                constrain_signed_word(a, a_abs, a_negative, 1);
                constrain_signed_word(b, b_abs, b_negative, 3);
            } else {
                for (std::size_t i = 0; i < limb_count; ++i) {
                    constrain(a[i] - a_abs[i]);
                    constrain(b[i] - b_abs[i]);
                }
            }

            // Move the dividend within two rows of every low product coefficient.
            auto dividend_limbs = a_abs;
            allocate_chunks(dividend_limbs, 48, 3);

            // Rows 4–6 enforce the exact integer equality |a| = quotient * |b| + remainder.
            allocate_chunks(quotient_bytes, 16, 4);
            allocate_chunks(divisor_bytes, 16, 5);
            allocate_chunks(remainder, 0, 5);
            for (std::size_t i = 0; i < byte_count; ++i) {
                lookup(quotient_bytes[i], "byte_range_table/full");
                lookup(divisor_bytes[i], "byte_range_table/full");
            }

            chunks divisor_limbs(limb_count);
            for (std::size_t i = 0; i < limb_count; ++i) {
                divisor_limbs[i] = detail::byte_limb(divisor_bytes, i);
                constrain(b_abs[i] - divisor_limbs[i]);
            }

            TYPE previous_carry = 0;
            for (std::size_t i = 0; i < 2 * limb_count; ++i) {
                TYPE coefficient = detail::byte_product_limb(quotient_bytes, divisor_bytes, i) + previous_carry;
                if (i < limb_count) {
                    coefficient += remainder[i] - dividend_limbs[i];
                }

                TYPE carry = 0;
                if (i < 2 * limb_count - 1) {
                    if constexpr (stage == GenerationStage::assignment) {
                        carry = coefficient.to_integral() / limb_base;
                    }
                    allocate(carry, i % limb_count, i < limb_count ? 4 : 6);
                    // The first 16 columns are 16-bit. This additional check bounds carries to 13 bits,
                    // giving integer coefficients and carry terms strictly below 2^29 on both sides.
                    lookup(8 * carry, "chunk_16_bits/full");
                }
                constrain(coefficient - limb_base * carry);
                previous_carry = carry;
            }

            const TYPE divisor_sum = std::accumulate(divisor_limbs.begin(), divisor_limbs.end(), TYPE(0));
            TYPE divisor_inverse;
            if constexpr (stage == GenerationStage::assignment) {
                divisor_inverse = divisor_sum.is_zero() ? TYPE(0) : divisor_sum.inversed();
            }
            allocate(divisor_inverse, 48, 5);
            TYPE divisor_nonzero = divisor_sum * divisor_inverse;
            allocate(divisor_nonzero, 49, 5);
            constrain(divisor_sum * (1 - divisor_nonzero));

            // Row 7 proves remainder < |b| if the divisor is nonzero.
            allocate_chunks(difference, 0, 7);
            previous_carry = 1;
            for (std::size_t i = 0; i < limb_count; ++i) {
                const TYPE sum = remainder[i] + difference[i] + previous_carry;
                TYPE carry = 0;
                if (i < limb_count - 1) {
                    if constexpr (stage == GenerationStage::assignment) {
                        carry = sum.to_integral() / limb_base;
                    }
                    allocate(carry, limb_count + i, 7);
                    constrain(carry * (carry - 1));
                }
                constrain(divisor_nonzero * (sum - divisor_limbs[i] - limb_base * carry));
                previous_carry = carry;
            }

            // The result is zero for a zero divisor, otherwise apply the EVM quotient or remainder sign.
            chunks result_magnitude(limb_count);
            for (std::size_t i = 0; i < limb_count; ++i) {
                result_magnitude[i] = divisor_nonzero * (is_div ? detail::byte_limb(quotient_bytes, i) : remainder[i]);
            }
            allocate_chunks(result_magnitude, 16, 6);
            constexpr std::size_t last_row = rows - 1;
            allocate_chunks(res, 0, last_row);
            if constexpr (signed_arithmetic) {
                TYPE result_negative = a_negative;
                if (is_div) {
                    result_negative = a_negative + b_negative - 2 * a_negative * b_negative;
                }
                allocate(result_negative, 33, 3);
                auto result_negative_copy = result_negative;
                allocate(result_negative_copy, 48, 4);
                auto output_negative = result_negative_copy;
                allocate(output_negative, 48, 6);
                constrain_signed_word(res, result_magnitude, output_negative, last_row);
            } else {
                for (std::size_t i = 0; i < limb_count; ++i) {
                    constrain(res[i] - result_magnitude[i]);
                }
            }

            if constexpr (stage == GenerationStage::constraints) {
                zkevm_common::arithmetic_transition(context, state, last_row,
                                                    is_div ?
                                                        (signed_arithmetic ? zkevm_opcode::SDIV : zkevm_opcode::DIV) :
                                                        (signed_arithmetic ? zkevm_opcode::SMOD : zkevm_opcode::MOD),
                                                    /* next_memory_first = */ true);
                constrain(state.call_id_next() - state.call_id(last_row));
                constrain(state.bytecode_id_next() - state.bytecode_id(last_row));

                using rw = rw_256_table<FieldType, stage>;
                lookup(rw::stack_16_bit_lookup_reversed(state.call_id(0), state.stack_size(0) - 1, state.rw_counter(0),
                                                        TYPE(0), a),
                       "zkevm_rw_256");
                lookup(rw::stack_16_bit_lookup_reversed(state.call_id(2), state.stack_size(2) - 2,
                                                        state.rw_counter(2) + 1, TYPE(0), b),
                       "zkevm_rw_256");
                lookup(rw::stack_16_bit_lookup_reversed(state.call_id(last_row), state.stack_size(last_row) - 2,
                                                        state.rw_counter(last_row) + 2, TYPE(1), res),
                       "zkevm_rw_256");
            }
        }
    };

    template<typename FieldType, bool signed_arithmetic = false>
    class zkevm_div_mod_operation : public opcode_abstract<FieldType> {
    public:
        explicit zkevm_div_mod_operation(bool is_div) : is_div(is_div) {
        }

        std::size_t rows_amount() override {
            return zkevm_div_mod_bbf<FieldType, GenerationStage::assignment, signed_arithmetic>::rows;
        }

        void fill_context(typename generic_component<FieldType, GenerationStage::assignment>::context_type &context,
                          const opcode_input_type<FieldType, GenerationStage::assignment> &state) override {
            zkevm_div_mod_bbf<FieldType, GenerationStage::assignment, signed_arithmetic> operation(context, state,
                                                                                                   is_div);
        }

        void fill_context(typename generic_component<FieldType, GenerationStage::constraints>::context_type &context,
                          const opcode_input_type<FieldType, GenerationStage::constraints> &state) override {
            zkevm_div_mod_bbf<FieldType, GenerationStage::constraints, signed_arithmetic> operation(context, state,
                                                                                                    is_div);
        }

    private:
        bool is_div;
    };
}    // namespace nil::blueprint::bbf::zkevm_small_field
