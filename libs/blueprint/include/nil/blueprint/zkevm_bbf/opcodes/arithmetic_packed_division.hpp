#pragma once

#include <nil/blueprint/zkevm_bbf/opcodes/arithmetic_packed_product.hpp>

namespace nil::blueprint::bbf::zkevm_common {
    template<typename Field, GenerationStage Stage, class State, class StackLookup, class Workspace, bool Signed>
    class packed_division : public packed_product<Field, Stage, Workspace> {
        using base = packed_product<Field, Stage, Workspace>;
        using typename base::limbs;
        using typename base::TYPE;

        // For each half prove word = +/- magnitude (mod 2^256). For a zero
        // magnitude both signs give zero, including quotients truncated to zero.
        void apply_sign(const limbs &word, const TYPE &magnitude_low, const TYPE &magnitude_high, const TYPE &negative,
                        std::size_t column, std::size_t row) {
            TYPE low = this->pack(word, 0, 8) + (2 * negative - 1) * magnitude_low;
            TYPE low_carry {}, high_carry {};
            if constexpr (Stage == GenerationStage::assignment)
                low_carry = low.to_integral() >> 128;
            this->allocate(low_carry, column, row);
            TYPE high = this->pack(word, 8, 8) + (2 * negative - 1) * magnitude_high + low_carry;
            if constexpr (Stage == GenerationStage::assignment)
                high_carry = high.to_integral() >> 128;
            this->allocate(high_carry, column + 1, row);
            this->constrain(low_carry * (low_carry - 1));
            this->constrain(high_carry * (high_carry - 1));
            this->constrain(low - base::radix128 * low_carry);
            this->constrain(high - base::radix128 * high_carry);
        }

    public:
        using typename base::context_type;
        limbs res;
        packed_division(context_type &ctx, const State &state, bool is_div) : base(ctx), res(16) {
            constexpr std::size_t magnitudes = Signed ? 1 : 0;
            constexpr std::size_t qr = magnitudes + 1, carries = qr + 1, last = carries + 1;
            limbs a(16), b(16), abs_a(16), abs_b(16), quotient(16), remainder(16), difference(16);
            TYPE a_negative {}, b_negative {};
            if constexpr (Stage == GenerationStage::assignment) {
                const auto dividend = state.stack_top(), divisor = state.stack_top(1);
                const auto parts = divide_word(dividend, divisor, Signed);
                a = zkevm_word_to_field_element<Field>(dividend);
                b = zkevm_word_to_field_element<Field>(divisor);
                abs_a = zkevm_word_to_field_element<Field>(parts.dividend_magnitude);
                abs_b = zkevm_word_to_field_element<Field>(parts.divisor_magnitude);
                quotient = zkevm_word_to_field_element<Field>(parts.quotient_magnitude);
                remainder = zkevm_word_to_field_element<Field>(parts.remainder_magnitude);
                const zkevm_word_type gap =
                    divisor.is_zero() ? 0u : parts.divisor_magnitude - parts.remainder_magnitude - 1;
                difference = zkevm_word_to_field_element<Field>(gap);
                res = zkevm_word_to_field_element<Field>(is_div ? parts.quotient : parts.evm_remainder);
                a_negative = parts.dividend_negative;
                b_negative = parts.divisor_negative;
            }
            this->allocate_limbs(a, 0, 0);
            this->allocate_limbs(b, 16, 0);
            TYPE negative = 0;
            if constexpr (Signed) {
                this->allocate_limbs(abs_a, 0, magnitudes);
                this->allocate_limbs(abs_b, 16, magnitudes);
                this->allocate(a_negative, 32, magnitudes);
                this->allocate(b_negative, 33, magnitudes);
                for (auto sign : {a_negative, b_negative})
                    this->constrain(sign * (sign - 1));
                this->lookup(2 * (a.back() - 32768 * a_negative), "chunk_16_bits/full");
                this->lookup(2 * (b.back() - 32768 * b_negative), "chunk_16_bits/full");
                apply_sign(a, this->pack(abs_a, 0, 8), this->pack(abs_a, 8, 8), a_negative, 34, magnitudes);
                apply_sign(b, this->pack(abs_b, 0, 8), this->pack(abs_b, 8, 8), b_negative, 36, magnitudes);
                negative = a_negative;
                if (is_div)
                    negative = a_negative + b_negative - 2 * a_negative * b_negative;
                this->allocate(negative, 38, magnitudes);
            } else {
                abs_a = a;
                abs_b = b;
            }
            this->allocate_limbs(quotient, 0, qr);
            this->allocate_limbs(remainder, 16, qr);
            auto divisor = abs_b;
            this->allocate_limbs(divisor, 32, qr, true);
            this->product_equals(quotient, divisor, remainder, abs_a, carries);
            const TYPE nonzero = this->nonzero(divisor, 35, carries);
            this->allocate_limbs(difference, 0, last);
            this->allocate_limbs(res, 16, last);
            this->bound_remainder(remainder, difference, this->pack(divisor, 0, 8), this->pack(divisor, 8, 8), nonzero,
                                  32, last);
            const auto &magnitude = is_div ? quotient : remainder;
            const TYPE result_low = nonzero * this->pack(magnitude, 0, 8);
            const TYPE result_high = nonzero * this->pack(magnitude, 8, 8);
            if constexpr (Signed) {
                this->allocate(negative, 37, carries);
                apply_sign(res, result_low, result_high, negative, 33, last);
            } else {
                this->constrain(this->pack(res, 0, 8) - result_low);
                this->constrain(this->pack(res, 8, 8) - result_high);
            }
            if constexpr (Stage == GenerationStage::constraints) {
                arithmetic_transition(ctx, state, last,
                                      is_div ? (Signed ? zkevm_opcode::SDIV : zkevm_opcode::DIV) :
                                               (Signed ? zkevm_opcode::SMOD : zkevm_opcode::MOD));
                this->template stack_word<StackLookup>(state, a, 0, 1, 0, false);
                this->template stack_word<StackLookup>(state, b, 0, 2, 1, false);
                this->template stack_word<StackLookup>(state, res, last, 2, 2, true);
            }
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_common
