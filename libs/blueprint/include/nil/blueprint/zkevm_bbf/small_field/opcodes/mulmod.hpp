#pragma once

#include <nil/blueprint/zkevm_bbf/opcodes/one_row.hpp>

#include <nil/blueprint/zkevm_bbf/opcodes/arithmetic_words.hpp>

#include <nil/blueprint/zkevm_bbf/opcodes/arithmetic_transition.hpp>

#include <cstddef>
#include <numeric>
#include <span>
#include <utility>
#include <vector>

#include <nil/blueprint/zkevm_bbf/small_field/opcodes/abstract_opcode.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/word_limb_arithmetic.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/rw_256.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename FieldType, GenerationStage stage>
    class zkevm_mulmod_bbf : generic_component<FieldType, stage> {
        using typename generic_component<FieldType, stage>::context_type;
        using typename generic_component<FieldType, stage>::TYPE;
        using generic_component<FieldType, stage>::allocate;
        using generic_component<FieldType, stage>::constrain;
        using generic_component<FieldType, stage>::lookup;

        using chunks = std::vector<TYPE>;
        using wide_word = zkevm_common::product_word;
        static constexpr std::size_t limb_count = 16;
        static constexpr std::size_t byte_count = 32;
        static constexpr std::size_t limb_base = 1 << 16;
        static_assert(FieldType::modulus > (1u << 29), "MULMOD requires a field larger than 2^29");

        void allocate_chunks(std::span<TYPE> values, std::size_t column, std::size_t row) {
            for (std::size_t i = 0; i < values.size(); ++i) {
                allocate(values[i], column + i, row);
            }
        }

        void allocate_bytes(chunks &values, std::size_t column, std::size_t row) {
            allocate_chunks(values, column, row);
            for (const auto &value : values) {
                lookup(value, "byte_range_table/full");
            }
        }

        static chunks wide_chunks(const wide_word &word, std::size_t bits) {
            constexpr wide_word word_mask = extended_zkevm_mod - 1;
            const auto low =
                zkevm_word_to_field_element_flexible<FieldType>(zkevm_word_type(word & word_mask), 256 / bits, bits);
            const auto high =
                zkevm_word_to_field_element_flexible<FieldType>(zkevm_word_type(word >> 256), 256 / bits, bits);
            chunks result = low;
            result.insert(result.end(), high.begin(), high.end());
            return result;
        }

        template<typename CarryPosition>
        void constrain_product(const chunks &lhs, const chunks &rhs, const chunks &addend, const chunks &product,
                               CarryPosition carry_position) {
            const std::size_t output_limbs = (lhs.size() + rhs.size()) / 2;
            TYPE previous_carry = 0;
            for (std::size_t i = 0; i < output_limbs; ++i) {
                TYPE coefficient = detail::byte_product_limb(lhs, rhs, i) + previous_carry;
                if (i < addend.size()) {
                    coefficient += addend[i];
                }
                if (i < product.size()) {
                    coefficient -= product[i];
                }

                TYPE carry = 0;
                if (i + 1 < output_limbs) {
                    if constexpr (stage == GenerationStage::assignment) {
                        carry = coefficient.to_integral() / limb_base;
                    }
                    const auto [column, row] = carry_position(i);
                    allocate(carry, column, row);
                    if (column >= limb_count) {
                        lookup(carry, "chunk_16_bits/full");
                    }
                    // A 13-bit carry and at most 32 byte products per coefficient keep the equation
                    // strictly within ±2^29 as an integer, so field equality is integer equality.
                    lookup(8 * carry, "chunk_16_bits/full");
                }
                constrain(coefficient - limb_base * carry);
                previous_carry = carry;
            }
        }

    public:
        static constexpr std::size_t rows = 13;

        zkevm_mulmod_bbf(context_type &context, const opcode_input_type<FieldType, stage> &state) :
            generic_component<FieldType, stage>(context, false) {
            chunks a(limb_count), b(limb_count), modulus(limb_count);
            chunks a_bytes(byte_count), b_bytes(byte_count), modulus_bytes(byte_count);
            chunks product(2 * limb_count), quotient_bytes(2 * byte_count);
            chunks remainder(limb_count), difference(limb_count);

            if constexpr (stage == GenerationStage::assignment) {
                const auto a_word = state.stack_top();
                const auto b_word = state.stack_top(1);
                const auto modulus_word = state.stack_top(2);
                const auto effective_modulus = modulus_word.is_zero() ? zkevm_word_type(1) : modulus_word;
                const wide_word full_product = zkevm_common::full_word_product(a_word, b_word);
                const auto [quotient, full_remainder] =
                    zkevm_common::divide_for_witness(full_product, effective_modulus);
                const zkevm_word_type remainder_word(full_remainder);

                a = zkevm_word_to_field_element<FieldType>(a_word);
                b = zkevm_word_to_field_element<FieldType>(b_word);
                modulus = zkevm_word_to_field_element<FieldType>(modulus_word);
                a_bytes = zkevm_word_to_field_element_flexible<FieldType>(a_word, byte_count, 8);
                b_bytes = zkevm_word_to_field_element_flexible<FieldType>(b_word, byte_count, 8);
                modulus_bytes = zkevm_word_to_field_element_flexible<FieldType>(effective_modulus, byte_count, 8);
                product = wide_chunks(full_product, 16);
                quotient_bytes = wide_chunks(quotient, 8);
                remainder = zkevm_word_to_field_element<FieldType>(remainder_word);
                difference = zkevm_word_to_field_element<FieldType>(effective_modulus - remainder_word - 1);
            }

            // Rows 0–4 bind the input limbs and prove the full 512-bit product.
            allocate_chunks(a, 0, 0);
            allocate_chunks(b, 0, 1);
            allocate_bytes(a_bytes, 16, 2);
            allocate_bytes(b_bytes, 16, 3);
            for (std::size_t i = 0; i < limb_count; ++i) {
                constrain(a[i] - detail::byte_limb(a_bytes, i));
                constrain(b[i] - detail::byte_limb(b_bytes, i));
            }
            auto product_low = std::span<TYPE>(product).first(limb_count);
            auto product_high = std::span<TYPE>(product).subspan(limb_count);
            allocate_chunks(product_low, 0, 2);
            allocate_chunks(product_high, 0, 3);
            constrain_product(a_bytes, b_bytes, {}, product,
                              [](std::size_t i) { return std::pair {i, std::size_t(4)}; });

            // Bring the same product to row 8 using only the two-row rotations available to opcodes.
            allocate_chunks(product_low, 32, 4);
            allocate_chunks(product_low, 0, 6);
            allocate_chunks(product_low, 0, 8);
            allocate_chunks(product_high, 0, 5);
            allocate_chunks(product_high, 0, 7);
            allocate_chunks(product_high, 16, 8);

            // Rows 8–10 prove quotient * effective_modulus + remainder = product over 768 bits.
            allocate_bytes(quotient_bytes, 0, 9);
            allocate_bytes(modulus_bytes, 16, 10);
            allocate_chunks(remainder, 0, 10);
            constrain_product(quotient_bytes, modulus_bytes, remainder, product, [](std::size_t i) {
                constexpr std::size_t carries_in_first_row = 31;
                if (i < carries_in_first_row) {
                    return std::pair {32 + i, std::size_t(8)};
                }
                return std::pair {48 + i - carries_in_first_row, std::size_t(10)};
            });

            // Use one as the effective modulus exactly when the original modulus is zero.
            allocate_chunks(modulus, 0, 11);
            const TYPE modulus_sum = std::accumulate(modulus.begin(), modulus.end(), TYPE(0));
            TYPE modulus_inverse;
            if constexpr (stage == GenerationStage::assignment) {
                modulus_inverse = modulus_sum.is_zero() ? TYPE(0) : modulus_sum.inversed();
            }
            allocate(modulus_inverse, 16, 11);
            TYPE modulus_nonzero = modulus_sum * modulus_inverse;
            allocate(modulus_nonzero, 17, 11);
            constrain(modulus_sum * (1 - modulus_nonzero));

            // The final carry is zero, so remainder + difference + 1 = effective_modulus exactly.
            constexpr std::size_t last_row = rows - 1;
            allocate_chunks(difference, 0, last_row);
            TYPE previous_carry = 1;
            for (std::size_t i = 0; i < limb_count; ++i) {
                const TYPE modulus_limb = detail::byte_limb(modulus_bytes, i);
                TYPE expected_modulus_limb = modulus[i];
                if (i == 0) {
                    expected_modulus_limb += 1 - modulus_nonzero;
                }
                constrain(modulus_limb - expected_modulus_limb);
                const TYPE sum = remainder[i] + difference[i] + previous_carry;
                TYPE carry = 0;
                if (i + 1 < limb_count) {
                    if constexpr (stage == GenerationStage::assignment) {
                        carry = sum.to_integral() / limb_base;
                    }
                    allocate(carry, limb_count + i, last_row);
                    constrain(carry * (carry - 1));
                }
                constrain(sum - modulus_limb - limb_base * carry);
                previous_carry = carry;
            }

            if constexpr (stage == GenerationStage::constraints) {
                zkevm_common::arithmetic_transition(context, state, last_row, zkevm_opcode::MULMOD,
                                                    /* next_memory_first = */ true);
                constrain(state.call_id_next() - state.call_id(last_row));
                constrain(state.bytecode_id_next() - state.bytecode_id(last_row));

                using rw = rw_256_table<FieldType, stage>;
                lookup(rw::stack_16_bit_lookup_reversed(state.call_id(0), state.stack_size(0) - 1, state.rw_counter(0),
                                                        TYPE(0), a),
                       "zkevm_rw_256");
                lookup(rw::stack_16_bit_lookup_reversed(state.call_id(1), state.stack_size(1) - 2,
                                                        state.rw_counter(1) + 1, TYPE(0), b),
                       "zkevm_rw_256");
                lookup(rw::stack_16_bit_lookup_reversed(state.call_id(11), state.stack_size(11) - 3,
                                                        state.rw_counter(11) + 2, TYPE(0), modulus),
                       "zkevm_rw_256");
                lookup(rw::stack_16_bit_lookup_reversed(state.call_id(10), state.stack_size(10) - 3,
                                                        state.rw_counter(10) + 3, TYPE(1), remainder),
                       "zkevm_rw_256");
            }
        }
    };

    template<typename FieldType>
    using zkevm_mulmod_operation =
        zkevm_common::component_opcode<opcode_abstract<FieldType>, zkevm_mulmod_bbf,
                                       zkevm_mulmod_bbf<FieldType, GenerationStage::assignment>::rows>;
}    // namespace nil::blueprint::bbf::zkevm_small_field
