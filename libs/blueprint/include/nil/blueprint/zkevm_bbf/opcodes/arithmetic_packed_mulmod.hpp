#pragma once

#include <nil/blueprint/zkevm_bbf/opcodes/arithmetic_packed_product.hpp>

namespace nil::blueprint::bbf::zkevm_common {
    template<typename Field, GenerationStage Stage, class State, class StackLookup, class Workspace>
    class packed_mulmod : public packed_product<Field, Stage, Workspace> {
        using base = packed_product<Field, Stage, Workspace>;
        using typename base::limbs;
        using typename base::TYPE;

    public:
        using typename base::context_type;
        limbs res;
        packed_mulmod(context_type &ctx, const State &state) : base(ctx), res(16) {
            limbs a(16), b(16), modulus(16), product(32), quotient(32), difference(16);
            if constexpr (Stage == GenerationStage::assignment) {
                const auto x = state.stack_top(), y = state.stack_top(1), m = state.stack_top(2);
                const auto full = full_word_product(x, y);
                // Reducing modulo one proves an output of zero for EVM modulus zero.
                const auto denominator = m.is_zero() ? zkevm_word_type(1) : m;
                const auto [q, r] = divide_for_witness(full, denominator);
                a = zkevm_word_to_field_element<Field>(x);
                b = zkevm_word_to_field_element<Field>(y);
                modulus = zkevm_word_to_field_element<Field>(m);
                res = zkevm_word_to_field_element<Field>(zkevm_word_type(r));
                difference = zkevm_word_to_field_element<Field>(denominator - zkevm_word_type(r) - 1);
                for (std::size_t i = 0; i < product.size(); ++i) {
                    product[i] = static_cast<unsigned>((full >> (16 * i)) & 0xffff);
                    quotient[i] = static_cast<unsigned>((q >> (16 * i)) & 0xffff);
                }
            }
            this->allocate_limbs(a, 0, 0);
            this->allocate_limbs(b, 16, 0);
            this->allocate_limbs(product, 0, 1);
            this->product_equals(a, b, {}, product, 2);
            this->allocate_limbs(product, 0, 3, true);
            this->allocate_limbs(modulus, 32, 3);
            this->allocate_limbs(quotient, 0, 4);
            this->allocate_limbs(res, 32, 4);
            const TYPE nonzero = this->nonzero(modulus, 35, 5);
            auto effective = modulus;
            effective.front() += 1 - nonzero;
            this->product_equals(quotient, effective, res, product, 5);
            TYPE low = this->pack(effective, 0, 8), high = this->pack(effective, 8, 8);
            this->allocate(low, 37, 5);
            this->allocate(high, 38, 5);
            this->allocate_limbs(difference, 0, 6);
            this->bound_remainder(res, difference, low, high, TYPE(1), 32, 6);
            if constexpr (Stage == GenerationStage::constraints) {
                arithmetic_transition(ctx, state, 6, zkevm_opcode::MULMOD);
                this->template stack_word<StackLookup>(state, a, 0, 1, 0, false);
                this->template stack_word<StackLookup>(state, b, 0, 2, 1, false);
                this->template stack_word<StackLookup>(state, modulus, 3, 3, 2, false);
                this->template stack_word<StackLookup>(state, res, 4, 3, 3, true);
            }
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_common
