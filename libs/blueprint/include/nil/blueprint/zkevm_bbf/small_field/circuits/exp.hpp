#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <stdexcept>
#include <type_traits>
#include <utility>
#include <vector>

#include <nil/blueprint/bbf/generic.hpp>
#include <nil/blueprint/zkevm_bbf/types/zkevm_word.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename FieldType, GenerationStage stage>
    class exponentiation : public generic_component<FieldType, stage> {
        using component = generic_component<FieldType, stage>;
        using component::allocate;
        using component::constrain;
        using component::lookup;
        using component::lookup_table;
        using typename component::context_type;

        static constexpr std::size_t word_bytes = 32;
        static constexpr std::size_t word_limbs = word_bytes / 2;
        static constexpr std::size_t radix = 256;
        static_assert(FieldType::modulus > word_bytes * 255 * 255 + (radix + 1) * 65535 + 255,
                      "The field must contain the byte multiplication carry equations");

        enum column : std::size_t {
            end,
            bit,
            base_bytes,
            exponent_bytes = base_bytes + word_bytes,
            result_bytes = exponent_bytes + word_bytes,
            square_bytes = result_bytes + word_bytes,
            exponent_carry = square_bytes + word_bytes,
            square_carry = exponent_carry + word_bytes,
            square_carry_high = square_carry + word_bytes,
            result_carry = square_carry_high + word_bytes,
            result_carry_high = result_carry + word_bytes,
            lookup_base = result_carry_high + word_bytes,
            lookup_exponent = lookup_base + word_limbs,
            lookup_result = lookup_exponent + word_limbs,
            witnesses = lookup_result + word_limbs,
        };

    public:
        using typename component::table_params;
        using typename component::TYPE;
        using operands = std::pair<zkevm_word_type, zkevm_word_type>;
        using input_type =
            std::conditional_t<stage == GenerationStage::assignment, std::vector<operands>, std::nullptr_t>;

        static table_params get_minimal_requirements(std::size_t max_steps) {
            if (max_steps == std::numeric_limits<std::size_t>::max()) {
                throw std::invalid_argument("Invalid exponentiation step capacity");
            }
            return {witnesses, 0, 0, max_steps + 1};
        }

        static void allocate_public_inputs(context_type &, input_type &, std::size_t) {
        }

        exponentiation(context_type &context, const input_type &input, std::size_t max_steps) :
            component(context, false) {
            get_minimal_requirements(max_steps);
            bytes previous_base {}, previous_exponent {}, previous_result {};
            TYPE previous_end = 0;
            std::size_t event = 0;
            std::size_t bits_left = 0;
            operands current_event {};

            if constexpr (stage == GenerationStage::assignment) {
                std::size_t capacity_left = max_steps;
                for (const auto &[base, power] : input) {
                    const auto bits = exponent_bits(power);
                    if (bits > capacity_left) {
                        throw std::invalid_argument("Exponentiations exceed the small-field step capacity");
                    }
                    capacity_left -= bits;
                }
            }

            for (std::size_t row = 0; row < max_steps; ++row) {
                TYPE last = 0;
                TYPE exponent_bit = 0;
                bytes base_word {}, prefix {}, result {}, square {};
                TYPE continuing = 0;
                if (row != 0) {
                    continuing = 1 - previous_end;
                }

                if constexpr (stage == GenerationStage::assignment) {
                    if (bits_left == 0) {
                        current_event = event < input.size() ? input[event++] : operands {};
                        bits_left = exponent_bits(current_event.second);
                    }
                    exponent_bit = boost::multiprecision::bit_test(current_event.second, --bits_left);
                    last = bits_left == 0;
                    auto base = current_event.first;
                    for (auto &byte : base_word) {
                        byte = static_cast<std::uint8_t>(base & 255);
                        base >>= 8;
                    }
                }

                allocate(last, end, row);
                allocate(exponent_bit, bit, row);
                constrain(last * (1 - last));
                constrain(exponent_bit * (1 - exponent_bit));

                TYPE prefix_carry = exponent_bit;
                bytes prior_accumulator {}, factor {};
                for (std::size_t i = 0; i < word_bytes; ++i) {
                    allocate(base_word[i], base_bytes + i, row);
                    check_byte(base_word[i]);
                    if (row != 0) {
                        constrain(continuing * (base_word[i] - previous_base[i]));
                    }

                    // Track the integer exponent prefix with no overflow out of bit 255.
                    const TYPE doubled = 2 * continuing * previous_exponent[i] + prefix_carry;
                    TYPE carry = 0;
                    if constexpr (stage == GenerationStage::assignment) {
                        const auto value = static_cast<std::uint32_t>(doubled.to_integral());
                        prefix[i] = value % radix;
                        carry = value / radix;
                    }
                    allocate(prefix[i], exponent_bytes + i, row);
                    check_byte(prefix[i]);
                    allocate(carry, exponent_carry + i, row);
                    constrain(carry * (1 - carry));
                    constrain(doubled - prefix[i] - radix * carry);
                    prefix_carry = carry;

                    const std::size_t unit = i == 0 ? 1 : 0;
                    prior_accumulator[i] = unit + continuing * (previous_result[i] - unit);
                    factor[i] = unit + exponent_bit * (base_word[i] - unit);
                }
                constrain(prefix_carry);

                // Consume bits from most to least significant, squaring before multiplying.
                multiply(prior_accumulator, prior_accumulator, square, square_bytes, square_carry, square_carry_high,
                         row);
                multiply(square, factor, result, result_bytes, result_carry, result_carry_high, row);

                allocate_lookup_word(base_word, lookup_base, row);
                allocate_lookup_word(prefix, lookup_exponent, row);
                allocate_lookup_word(result, lookup_result, row);
                previous_base = base_word;
                previous_exponent = prefix;
                previous_result = result;
                previous_end = last;
            }
            if (max_steps != 0) {
                constrain(previous_end - 1);
            }

            // Inactive opcode lookups require a neutral tuple even at full capacity.
            std::vector<std::size_t> table_columns {end};
            for (std::size_t col = lookup_base; col < witnesses; ++col) {
                table_columns.push_back(col);
            }
            for (auto col : table_columns) {
                TYPE zero = 0;
                allocate(zero, col, max_steps);
                constrain(zero);
            }
            lookup_table("zkevm_exp_small", table_columns, 0, max_steps + 1);
        }

    private:
        using bytes = std::array<TYPE, word_bytes>;

        static std::size_t exponent_bits(const zkevm_word_type &power) {
            return power == 0 ? 1 : boost::multiprecision::msb(power) + 1;
        }

        void check_byte(const TYPE &value) {
            lookup(value, "byte_range_table/full");
        }

        void allocate_lookup_word(const bytes &word, std::size_t col, std::size_t row) {
            for (std::size_t i = 0; i < word_limbs; ++i) {
                TYPE limb = word[2 * i] + radix * word[2 * i + 1];
                allocate(limb, col + i, row);
            }
        }

        void multiply(const bytes &left, const bytes &right, bytes &result, std::size_t result_col,
                      std::size_t carry_col, std::size_t carry_high_col, std::size_t row) {
            // Only the low 32 base-256 digits contribute modulo 2^256.
            TYPE carry = 0;
            for (std::size_t i = 0; i < word_bytes; ++i) {
                TYPE total = carry;
                for (std::size_t j = 0; j <= i; ++j) {
                    total += left[j] * right[i - j];
                }
                TYPE next_carry = 0;
                TYPE carry_high = 0;
                if constexpr (stage == GenerationStage::assignment) {
                    const auto value = static_cast<std::uint32_t>(total.to_integral());
                    result[i] = value % radix;
                    next_carry = value / radix;
                    carry_high = value / (radix * radix);
                }
                allocate(result[i], result_col + i, row);
                allocate(next_carry, carry_col + i, row);
                allocate(carry_high, carry_high_col + i, row);
                check_byte(result[i]);
                check_byte(carry_high);
                check_byte(next_carry - radix * carry_high);
                constrain(total - result[i] - radix * next_carry);
                carry = next_carry;
            }
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_small_field
