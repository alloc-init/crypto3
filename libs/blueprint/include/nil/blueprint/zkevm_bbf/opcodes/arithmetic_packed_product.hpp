#pragma once

#include <numeric>
#include <vector>
#include <nil/blueprint/bbf/generic.hpp>
#include <nil/blueprint/zkevm_bbf/opcodes/arithmetic_transition.hpp>
#include <nil/blueprint/zkevm_bbf/opcodes/arithmetic_words.hpp>

namespace nil::blueprint::bbf::zkevm_common {
    // The packed backends use radix-2^64 coefficients assembled from U16 cells.
    template<typename Field, GenerationStage Stage, class Workspace>
    class packed_product : public generic_component<Field, Stage> {
        using base = generic_component<Field, Stage>;
        static_assert(Field::modulus_bits > 145 && Workspace::columns >= 48 && Workspace::u16_columns >= 32);

    protected:
        using typename base::context_type;
        using typename base::TYPE;
        using limbs = std::vector<TYPE>;
        static constexpr typename Field::value_type radix64 = 0x10000000000000000_cppui_modular254;
        static constexpr typename Field::value_type radix128 = 0x100000000000000000000000000000000_cppui_modular254;
        packed_product(context_type &ctx) : base(ctx, false) {
        }

        void allocate_limbs(limbs &word, std::size_t column, std::size_t row, bool already_bounded = false) {
            for (std::size_t i = 0; i < word.size(); ++i) {
                this->allocate(word[i], column + i, row);
                if (!already_bounded && column + i >= Workspace::u16_columns)
                    this->lookup(word[i], "chunk_16_bits/full");
            }
        }

        static TYPE pack(const limbs &word, std::size_t first, std::size_t count) {
            TYPE value = 0;
            for (std::size_t i = first + count; i != first; --i)
                value = value * 65536 + word[i - 1];
            return value;
        }

        static limbs coefficients(const limbs &word) {
            limbs result;
            for (std::size_t i = 0; i < word.size(); i += 4)
                result.push_back(pack(word, i, 4));
            return result;
        }

        // The last output coefficient has no outgoing carry. Higher coefficients
        // are nonnegative and must each be zero. All sides fit below 2^145,
        // even for the full five-U16 (80-bit) representation of a carry.
        void product_equals(const limbs &left, const limbs &right, const limbs &addition, const limbs &expected,
                            std::size_t carry_row) {
            const auto a = coefficients(left), b = coefficients(right);
            const auto add = coefficients(addition), out = coefficients(expected);
            TYPE previous = 0;
            for (std::size_t k = 0; k < a.size() + b.size() - 1; ++k) {
                TYPE coefficient = previous;
                for (std::size_t i = 0; i < a.size(); ++i) {
                    if (i <= k && k - i < b.size())
                        coefficient += a[i] * b[k - i];
                }
                if (k < add.size())
                    coefficient += add[k];
                if (k < out.size())
                    coefficient -= out[k];
                TYPE next = 0;
                if (k + 1 < out.size()) {
                    limbs parts(5);
                    if constexpr (Stage == GenerationStage::assignment) {
                        const auto carry = coefficient.to_integral() >> 64;
                        for (std::size_t j = 0; j < parts.size(); ++j)
                            parts[j] = (carry >> (16 * j)) & 0xffff;
                    }
                    allocate_limbs(parts, 5 * k, carry_row);
                    next = pack(parts, 0, parts.size());
                }
                this->constrain(coefficient - radix64 * next);
                previous = next;
            }
            // A 4x4-limb product can have an eighth output limb due to its last carry.
            if (out.size() == a.size() + b.size())
                this->constrain(previous - out.back());
        }

        TYPE nonzero(const limbs &word, std::size_t column, std::size_t row) {
            TYPE sum = std::accumulate(word.begin(), word.end(), TYPE(0));
            TYPE inverse {};
            if constexpr (Stage == GenerationStage::assignment)
                inverse = sum.is_zero() ? 0 : sum.inversed();
            this->allocate(inverse, column, row);
            TYPE flag = sum * inverse;
            this->allocate(flag, column + 1, row);
            this->constrain(sum * (1 - flag));
            return flag;
        }

        // With U128 halves, one Boolean carry suffices to prove a strict bound
        // over all 256 bits. Optionally enforce it only for nonzero divisors.
        void bound_remainder(const limbs &remainder, const limbs &difference, const TYPE &modulus_lo,
                             const TYPE &modulus_hi, const TYPE &enabled, std::size_t column, std::size_t row) {
            const TYPE low = pack(remainder, 0, 8) + pack(difference, 0, 8) + 1;
            TYPE carry {};
            if constexpr (Stage == GenerationStage::assignment)
                carry = low.to_integral() >> 128;
            this->allocate(carry, column, row);
            this->constrain(carry * (carry - 1));
            this->constrain(enabled * (low - modulus_lo - radix128 * carry));
            this->constrain(enabled * (pack(remainder, 8, 8) + pack(difference, 8, 8) + carry - modulus_hi));
        }

        template<class StackLookup, class State>
        void stack_word(const State &state, const limbs &word, std::size_t row, unsigned depth, unsigned delta,
                        bool write) {
            if constexpr (Stage == GenerationStage::constraints) {
                const limbs big_endian(word.rbegin(), word.rend());
                this->lookup(StackLookup::row(state.call_id(row), state.stack_size(row) - depth,
                                              state.rw_counter(row) + delta, TYPE(write), big_endian),
                             StackLookup::table_name);
            }
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_common
