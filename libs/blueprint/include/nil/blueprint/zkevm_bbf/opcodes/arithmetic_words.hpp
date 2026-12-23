#pragma once

#include <nil/blueprint/zkevm_bbf/util.hpp>

namespace nil::blueprint::bbf::zkevm_common {
    // Both ADD and SUB prove lhs + rhs = sum modulo 2^256.
    struct addition_words {
        zkevm_word_type lhs, rhs, sum;
    };
    inline addition_words addition_relation(const zkevm_word_type &top, const zkevm_word_type &next, bool add) {
        if (add)
            return {top, next, top + next};
        return {subtract_words(top, next), next, top};
    }

    using sum_word = boost::multiprecision::number<boost::multiprecision::backends::cpp_int_modular_backend<257>>;
    using product_word = boost::multiprecision::number<boost::multiprecision::backends::cpp_int_modular_backend<512>>;
    inline sum_word full_word_sum(const zkevm_word_type &a, const zkevm_word_type &b) {
        return sum_word(a) + sum_word(b);
    }
    inline product_word full_word_product(const zkevm_word_type &a, const zkevm_word_type &b) {
        return product_word(a) * product_word(b);
    }

    template<typename UInt>
    struct division_witness {
        UInt quotient, remainder;
    };

    // Keep numerator = quotient * divisor + remainder even when divisor is zero.
    // The EVM result and the small-field modular gadgets have separate zero-divisor rules.
    template<typename UInt>
    division_witness<UInt> divide_for_witness(const UInt &numerator, const zkevm_word_type &divisor) {
        if (divisor.is_zero())
            return {0, numerator};
        const UInt denominator(divisor);
        return {numerator / denominator, numerator % denominator};
    }

    struct word_division {
        bool dividend_negative, divisor_negative;
        zkevm_word_type dividend_magnitude, divisor_magnitude, quotient_magnitude, remainder_magnitude;
        zkevm_word_type quotient, relation_remainder, evm_remainder;
    };

    inline word_division divide_word(const zkevm_word_type &dividend, const zkevm_word_type &divisor,
                                     bool signed_arithmetic) {
        const bool a_negative = signed_arithmetic && is_negative(dividend);
        const bool b_negative = signed_arithmetic && is_negative(divisor);
        const auto a = a_negative ? negate_word(dividend) : dividend;
        const auto b = b_negative ? negate_word(divisor) : divisor;
        const auto [q, r] = divide_for_witness(a, b);
        // The 256-bit quotient of MIN_INT / -1 already has the required wrapped encoding.
        const auto quotient = a_negative != b_negative ? negate_word(q) : q;
        const auto remainder = a_negative ? negate_word(r) : r;
        return {a_negative, b_negative, a, b, q, r, quotient, remainder, b.is_zero() ? 0u : remainder};
    }

    // A logical shift can use a 256 sentinel. Right-shift division and signed extension
    // use a nonzero power of two and an independent indicator for amounts above 255.
    inline unsigned bounded_shift(const zkevm_word_type &amount, unsigned large_shift) {
        return amount < 256 ? static_cast<unsigned>(amount) : large_shift;
    }

    struct signed_shift_words {
        unsigned distance;
        bool negative;
        zkevm_word_type divisor, logical_result, remainder, result;
    };
    inline signed_shift_words arithmetic_right_shift(const zkevm_word_type &value, const zkevm_word_type &amount) {
        const auto distance = bounded_shift(amount, 255);
        const bool negative = is_negative(value);
        const zkevm_word_type divisor = zkevm_word_type(1) << distance;
        const zkevm_word_type logical = value >> distance;
        const zkevm_word_type mask = negative ? (~zkevm_word_type(0) << (256 - distance)) : 0u;
        return {distance, negative, divisor, logical, value % divisor, logical | mask};
    }

    template<class T>
    T exp_gas_balance(const T &before, const T &after, const T &significant_bytes) {
        return before - after - exp_base_gas - exp_byte_gas * significant_bytes;
    }
}    // namespace nil::blueprint::bbf::zkevm_common
