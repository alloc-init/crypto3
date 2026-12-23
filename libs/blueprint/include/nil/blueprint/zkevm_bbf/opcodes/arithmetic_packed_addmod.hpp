#pragma once

#include <nil/blueprint/zkevm_bbf/opcodes/arithmetic_packed_product.hpp>

namespace nil::blueprint::bbf::zkevm_common {
    template<typename Field, GenerationStage Stage, class State, class StackLookup, class Workspace>
    class packed_addmod : public packed_product<Field, Stage, Workspace> {
        using base = packed_product<Field, Stage, Workspace>;
        using typename base::limbs;
        using typename base::TYPE;

    public:
        using typename base::context_type;
        limbs res;
        packed_addmod(context_type &ctx, const State &state) : base(ctx), res(16) {
            limbs a(16), b(16), modulus(16), sum(16), quotient(16), difference(16);
            TYPE sum_top {}, quotient_top {};
            if constexpr (Stage == GenerationStage::assignment) {
                const auto x = state.stack_top(), y = state.stack_top(1), m = state.stack_top(2);
                const auto full = full_word_sum(x, y);
                const auto denominator = m.is_zero() ? zkevm_word_type(1) : m;
                const auto [q, r] = divide_for_witness(full, denominator);
                a = zkevm_word_to_field_element<Field>(x);
                b = zkevm_word_to_field_element<Field>(y);
                modulus = zkevm_word_to_field_element<Field>(m);
                sum = zkevm_word_to_field_element<Field>(zkevm_word_type(full));
                quotient = zkevm_word_to_field_element<Field>(zkevm_word_type(q));
                sum_top = bit_test(full, 256);
                quotient_top = bit_test(q, 256);
                res = zkevm_word_to_field_element<Field>(zkevm_word_type(r));
                difference = zkevm_word_to_field_element<Field>(denominator - zkevm_word_type(r) - 1);
            }
            this->allocate_limbs(a, 0, 0);
            this->allocate_limbs(b, 16, 0);
            this->allocate_limbs(sum, 0, 1);
            this->allocate(sum_top, 16, 1);
            this->constrain(sum_top * (sum_top - 1));
            TYPE low_total = this->pack(a, 0, 8) + this->pack(b, 0, 8);
            TYPE carry {};
            if constexpr (Stage == GenerationStage::assignment)
                carry = low_total.to_integral() >> 128;
            this->allocate(carry, 17, 1);
            this->constrain(carry * (carry - 1));
            this->constrain(low_total - this->pack(sum, 0, 8) - base::radix128 * carry);
            this->constrain(this->pack(a, 8, 8) + this->pack(b, 8, 8) + carry - this->pack(sum, 8, 8) -
                            base::radix128 * sum_top);
            this->allocate_limbs(modulus, 32, 1);
            this->allocate_limbs(quotient, 0, 2);
            this->allocate(quotient_top, 16, 2);
            this->constrain(quotient_top * (quotient_top - 1));
            this->allocate_limbs(res, 32, 2);
            // Pad the one-bit upper limb to one full radix-2^64 coefficient.
            sum.insert(sum.end(), {sum_top, TYPE(0), TYPE(0), TYPE(0)});
            quotient.insert(quotient.end(), {quotient_top, TYPE(0), TYPE(0), TYPE(0)});
            const TYPE nonzero = this->nonzero(modulus, 35, 3);
            auto effective = modulus;
            effective.front() += 1 - nonzero;
            this->product_equals(quotient, effective, res, sum, 3);
            TYPE low = this->pack(effective, 0, 8), high = this->pack(effective, 8, 8);
            this->allocate(low, 37, 3);
            this->allocate(high, 38, 3);
            this->allocate_limbs(difference, 0, 4);
            this->bound_remainder(res, difference, low, high, TYPE(1), 32, 4);
            if constexpr (Stage == GenerationStage::constraints) {
                arithmetic_transition(ctx, state, 4, zkevm_opcode::ADDMOD);
                this->template stack_word<StackLookup>(state, a, 0, 1, 0, false);
                this->template stack_word<StackLookup>(state, b, 0, 2, 1, false);
                this->template stack_word<StackLookup>(state, modulus, 1, 3, 2, false);
                this->template stack_word<StackLookup>(state, res, 2, 3, 3, true);
            }
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_common
