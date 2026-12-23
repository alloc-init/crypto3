//---------------------------------------------------------------------------//
// Copyright (c) 2026 Alloc Init Labs Inc.
// Copyright (c) 2026 [[alloc]init]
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

#ifndef CRYPTO3_BLUEPRINT_R1CS_ARITHMETIC_HPP
#define CRYPTO3_BLUEPRINT_R1CS_ARITHMETIC_HPP

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

#include <boost/multiprecision/integer.hpp>

#include <nil/crypto3/zk/snark/arithmetization/bit_comparison.hpp>
#include <nil/blueprint/r1cs/circuit_builder.hpp>

namespace nil::blueprint::r1cs {

    /**
     * Unsigned, little-endian operations on a live R1CS builder. Bit vectors must be nonempty
     * and belong to this circuit pass. Binary integer operations require equal widths. They
     * use bounded limbs, so their widths can exceed the field width. Scalar packing, decomposition
     * and range checks instead accept widths from 1 through the bit length of the prime modulus.
     *
     * @code
     * auto child = builder.scoped("amount");
     * nil::blueprint::r1cs::arithmetic ops(child);
     * auto x = ops.unpack_le(left, 64);
     * auto y = ops.unpack_le(right, 64);
     * auto sum = ops.add(x, y);
     * child.assert_zero(sum.carry.expression(), "no overflow");
     * ops.assert_less_equal(sum.bits, limit);
     * child.assert_equal(ops.pack_le(sum.bits), output);
     * @endcode
     *
     * Bounds are native or multiprecision integers other than bool. Invalid widths and
     * negative bounds throw std::invalid_argument. Comparisons
     * return checked bits. Assertions constrain the result and the caller checks satisfaction.
     */
    template<typename FieldType, typename ConstraintSystem = crypto3::zk::snark::r1cs_constraint_system<FieldType>>
    class arithmetic {
    public:
        using builder_type = circuit_builder<FieldType, ConstraintSystem>;
        using field_type = FieldType;
        using value_type = typename field_type::value_type;
        using variable_type = typename builder_type::variable_type;
        using combination_type = typename builder_type::combination_type;
        using bit_type = typename builder_type::bit_type;
        using bits_type = std::vector<bit_type>;
        using bit_span = std::span<const bit_type>;

        // Some fields use a storage width larger than the bit length of their modulus.
        static constexpr std::size_t field_bits = boost::multiprecision::msb(field_type::modulus) + 1;

        struct addition_result {
            bits_type bits;
            bit_type carry;
        };

        struct subtraction_result {
            bits_type bits;
            bit_type borrow;
        };

        explicit arithmetic(circuit_builder<FieldType, ConstraintSystem> &builder) : builder_(builder) {
        }

        /** Return sum_i 2^i * bits[i]. For a full-width input also constrain the integer to be < p. */
        combination_type pack_le(bit_span bits) {
            check_field_width(bits.size());
            validate(bits);
            constrain_canonical(bits);
            return combine(bits, true);
        }

        /**
         * Allocate checked bits for the unique canonical representative of x. Even at full
         * width the integer x+p cannot satisfy the decomposition. A witness that does not fit
         * the requested width throws std::out_of_range before any bits are appended.
         */
        bits_type unpack_le(combination_type x, std::size_t width) {
            check_field_width(width);
            builder_.normalize(x);
            (void)builder_.next_index(width);
            bits_type bits;
            bits.reserve(width);
            using integer_type = typename field_type::integral_type;
            integer_type integer {};
            for (std::size_t i = 0; i < width; ++i) {
                bits.emplace_back(builder_.allocate_bit([&] {
                    if (i == 0) {
                        integer = builder_.evaluate(x).to_integral();
                        if (integer != 0 && boost::multiprecision::msb(integer) >= width) {
                            throw std::out_of_range("R1CS integer exceeds decomposition width");
                        }
                    }
                    return boost::multiprecision::bit_test(integer, i);
                }));
            }
            constrain_canonical(bits);
            builder_.enforce([&] { return constraint_type {combine(bits, true), variable_type {0}, x}; });
            return bits;
        }

        /** Require the canonical value to lie in [0, 2^width). Shares unpack_le's witness checks. */
        void assert_range(combination_type x, std::size_t width) {
            (void)unpack_le(std::move(x), width);
        }

        bit_type less_than(bit_span a, bit_span b) {
            return subtract(a, b).borrow;
        }

        bit_type less_equal(bit_span a, bit_span b) {
            // a <= b iff a - b - 1 borrows, including when b is the maximum word.
            return subtract(a, b, bit_type::constant(true)).borrow;
        }

        template<detail::integer_bound Integer>
        bit_type less_than(bit_span a, const Integer &bound) {
            return compare_bound(a, bound, false);
        }

        template<detail::integer_bound Integer>
        bit_type less_equal(bit_span a, const Integer &bound) {
            return compare_bound(a, bound, true);
        }

        void assert_less_than(bit_span a, bit_span b) {
            builder_.assert_equal(less_than(a, b).expression(), variable_type {0});
        }

        template<detail::integer_bound Integer>
        void assert_less_than(bit_span bits, const Integer &input) {
            validate(bits);
            const auto bound = detail::evaluate_integer(input);
            check_bound(bound);
            if (bound == 0) {
                builder_.assert_zero(variable_type {0});
                return;
            }
            constrain_below(bits, bound);
        }

        void assert_less_equal(bit_span a, bit_span b) {
            builder_.assert_equal(less_equal(a, b).expression(), variable_type {0});
        }

        template<detail::integer_bound Integer>
        void assert_less_equal(bit_span bits, const Integer &bound) {
            // Comparing directly also works when bound+1 would overflow the host integer.
            builder_.assert_equal(less_equal(bits, bound).expression(), variable_type {0});
        }

        /** a + b + carry_in = bits + 2^n * carry. */
        addition_result add(bit_span a, bit_span b, bit_type carry_in = {}) {
            check_pair(a, b);
            builder_.check_owner(carry_in);
            const std::array inputs {a, b};
            auto result = sum(inputs, carry_in);
            const auto carry = result.back();
            result.pop_back();
            return {std::move(result), carry};
        }

        /** a - b - borrow_in = bits - 2^n * borrow. */
        subtraction_result subtract(bit_span a, bit_span b, bit_type borrow_in = {}) {
            // a + ~b + !borrow_in = 2^n + a - b - borrow_in.
            bits_type complement(b.size());
            std::ranges::transform(b, complement.begin(), &bit_type::negated);
            auto result = add(a, complement, borrow_in.negated());
            return {std::move(result.bits), result.carry.negated()};
        }

        /** Return all 2n product bits, with the high n bits containing the overflow of an n-bit result. */
        bits_type multiply(bit_span a, bit_span b) {
            check_pair(a, b);
            if (a.size() > bits_type {}.max_size() / 2) {
                throw std::length_error("R1CS product too wide");
            }
            bits_type result(2 * a.size());
            // A literal zero or power of two needs only rewiring.
            for (const auto &[factor, other] : {std::pair {a, b}, std::pair {b, a}}) {
                const auto one = std::ranges::find_if(factor, [](const auto &bit) { return bit != bit_type {}; });
                if (one == factor.end()) {
                    return result;
                }
                if (one->is_constant() &&
                    std::all_of(one + 1, factor.end(), [](const auto &bit) { return bit == bit_type {}; })) {
                    std::ranges::copy(other, result.begin() + (one - factor.begin()));
                    return result;
                }
            }

            constexpr auto limb = std::max<std::size_t>(1, (field_bits - 1) / 2);
            for (std::size_t i = 0; i < a.size(); i += limb) {
                const auto left = a.subspan(i, std::min(limb, a.size() - i));
                bits_type carry;
                for (std::size_t j = 0; j < b.size(); j += limb) {
                    const auto right = b.subspan(j, std::min(limb, b.size() - j));
                    const auto digit = bit_span(result).subspan(i + j, right.size());
                    const auto part = multiply_limb(left, right, digit, carry);
                    std::copy_n(part.begin(), right.size(), result.begin() + i + j);
                    carry.assign(part.begin() + right.size(), part.end());
                }
                std::ranges::copy(carry, result.begin() + i + b.size());
            }
            return result;
        }

        /** Return (y, x) when swap is true and (x, y) otherwise. */
        std::pair<variable_type, variable_type> conditional_swap(bit_type swap, combination_type x,
                                                                 combination_type y) {
            (void)builder_.next_index(2);
            const auto first = builder_.select(swap, y, x);
            const auto second = builder_.select(swap, std::move(x), std::move(y));
            return {first, second};
        }

        /**
         * Select a value from a nonempty table of circuit constants. The index has exactly
         * bit_width(table.size()-1) bits, including zero for a singleton. Missing entries in
         * a non-power-of-two table are excluded by constraints, even if their value would be zero.
         */
        combination_type lookup(bit_span index, std::span<const value_type> table) {
            if (table.empty() || index.size() != static_cast<std::size_t>(std::bit_width(table.size() - 1))) {
                throw std::invalid_argument("Incorrect R1CS lookup table or index width");
            }
            if (index.empty()) {
                return combination_type {table.front()};
            }
            validate(index);
            // Copy constants before any allocation can invalidate assignment-backed input spans.
            std::vector<combination_type> level(table.begin(), table.end());
            if (!std::has_single_bit(level.size())) {
                constrain_below(index, level.size());
            }
            for (auto bit : index) {
                std::size_t next = 0;
                for (std::size_t i = 0; i < level.size(); i += 2) {
                    auto high = i + 1 < level.size() ? std::move(level[i + 1]) : combination_type {value_type::zero()};
                    level[next++] = builder_.select(bit, std::move(high), std::move(level[i]));
                }
                level.resize(next);
            }
            return std::move(level.front());
        }

    private:
        template<std::size_t Width, typename Field, typename System>
            requires(Width > 0)
        friend class word;

        using constraint_type = typename builder_type::constraint_type;
        builder_type &builder_;

        static void check_field_width(std::size_t width) {
            if (width == 0 || width > field_bits) {
                throw std::invalid_argument("Invalid R1CS field bit width");
            }
        }

        void validate(bit_span bits) const {
            if (bits.empty()) {
                throw std::invalid_argument("Empty R1CS integer");
            }
            builder_.validate_bits(bits);
        }

        void check_pair(bit_span a, bit_span b) const {
            if (a.size() != b.size()) {
                throw std::invalid_argument("Unequal R1CS integer widths");
            }
            validate(a);
            validate(b);
        }

        template<typename Integer>
        static void check_bound(const Integer &bound) {
            if (bound < 0) {
                throw std::invalid_argument("Negative R1CS integer bound");
            }
        }

        using terms_type = std::vector<crypto3::math::linear_term<variable_type>>;

        // Merge repeated wires once, retaining complemented terms as affine expressions.
        static void append_terms(terms_type &terms, bit_span bits, bool binary_weights) {
            auto weight = value_type::one();
            for (const auto &bit : bits) {
                for (const auto &term : bit.expression()) {
                    terms.emplace_back(term * weight);
                }
                if (binary_weights) {
                    weight += weight;
                }
            }
        }

        static combination_type combine(bit_span bits, bool binary_weights) {
            terms_type terms;
            append_terms(terms, bits, binary_weights);
            return combination_type {terms};
        }

        void constrain_canonical(bit_span bits) {
            if (bits.size() == field_bits) {
                constrain_below(bits, field_type::modulus);
            }
        }

        template<typename Integer>
        void constrain_below(bit_span bits, const Integer &bound) {
            auto prefix = bit_type::constant(true);
            crypto3::zk::snark::for_each_bit_comparison(
                bound, bits.size(), field_type::modulus, [&](std::size_t i) { prefix = bits[i]; },
                [&](std::size_t i) { prefix = builder_.and_bits(prefix, bits[i]); },
                [&](std::size_t first, std::size_t end) {
                    builder_.enforce([&] {
                        const auto sum = combine(bits.subspan(first, end - first), false);
                        return constraint_type {prefix.expression(), sum, value_type::zero()};
                    });
                });
        }

        template<typename Integer>
        bit_type compare_bound(bit_span a, const Integer &input, bool inclusive) {
            validate(a);
            const auto bound = detail::evaluate_integer(input);
            check_bound(bound);
            if (bound != 0 && boost::multiprecision::msb(bound) >= a.size()) {
                return bit_type::constant(true);
            }
            // With a literal bound each borrow simplifies to one AND or OR.
            // No difference bits are needed, and constant prefixes fold for free.
            auto borrow = bit_type::constant(inclusive);
            for (std::size_t i = 0; i < a.size(); ++i) {
                const auto low = a[i].negated();
                borrow = boost::multiprecision::bit_test(bound, i) ? builder_.or_bits(low, borrow) :
                                                                     builder_.and_bits(low, borrow);
            }
            return borrow;
        }

        // The caller bounds the integer by 2^width - 1 < p. Fold constants in both passes.
        bits_type split_limb(combination_type x, std::size_t width) {
            if (x.terms.empty()) {
                return bits_type(width);
            }
            if (x.terms.size() == 1 && x.terms.front().index == 0) {
                const auto value = x.terms.front().coeff.to_integral();
                bits_type bits(width);
                for (std::size_t i = 0; i < width; ++i) {
                    bits[i] = bit_type::constant(boost::multiprecision::bit_test(value, i));
                }
                return bits;
            }
            return unpack_le(std::move(x), width);
        }

        // A single-bit limb needs no decomposition. This base case also works
        // over fields of order two and three, which cannot encode a two-bit sum.
        bits_type add_bits(bit_type a, bit_type b, bit_type carry) {
            const auto different = builder_.xor_bits(a, b);
            if (carry.is_constant()) {
                return carry == bit_type {} ? bits_type {different, builder_.and_bits(a, b)} :
                                              bits_type {different.negated(), builder_.or_bits(a, b)};
            }
            const auto low = builder_.xor_bits(different, carry);
            return {low, builder_.select(different, carry, a)};
        }

        // Rewire low bits while the carry can be determined from wire identities.
        // Among three bits, an equal pair becomes the carry and leaves the third
        // bit as the sum. A complementary pair adds one to the third bit.
        static std::size_t fold_sum_prefix(bit_span a, bit_span b, bits_type &result) {
            std::size_t i = 0;
            for (; i < a.size(); ++i) {
                const auto carry = result[i];
                if (a[i] == b[i]) {
                    result[i + 1] = a[i];
                } else if (a[i] == carry || b[i] == carry) {
                    result[i] = a[i] == carry ? b[i] : a[i];
                    result[i + 1] = carry;
                } else if (a[i] == b[i].negated()) {
                    result[i] = carry.negated();
                    result[i + 1] = carry;
                } else if (a[i] == carry.negated() || b[i] == carry.negated()) {
                    result[i + 1] = a[i] == carry.negated() ? b[i] : a[i];
                    result[i] = result[i + 1].negated();
                } else {
                    break;
                }
            }
            return i;
        }

        // All inputs have already been checked. For k addends the incoming carry is
        // at most k-1, so a limb of m bits has total <= k * 2^m - 1.
        bits_type sum(std::span<const bit_span> inputs, bit_type carry_in = {}) {
            const auto width = inputs.front().size();
            const std::size_t extra = std::bit_width(inputs.size() - 1);
            bits_type result(width + extra);
            result.front() = carry_in;
            const auto first = inputs.size() == 2 ? fold_sum_prefix(inputs[0], inputs[1], result) : 0;
            const auto limb = std::max<std::size_t>(1, field_bits - 1 - extra);
            for (std::size_t i = first; i < width; i += limb) {
                const auto count = std::min(limb, width - i);
                // The high bits of each window are the carry into the next one.
                if (count == 1 && inputs.size() == 2) {
                    const auto part = add_bits(inputs[0][i], inputs[1][i], result[i]);
                    std::ranges::copy(part, result.begin() + i);
                    continue;
                }
                terms_type terms;
                append_terms(terms, bit_span(result).subspan(i, extra), true);
                for (auto input : inputs) {
                    append_terms(terms, input.subspan(i, count), true);
                }
                const auto part = split_limb(combination_type {terms}, count + extra);
                std::ranges::copy(part, result.begin() + i);
            }
            return result;
        }

        bits_type multiply_limb(bit_span a, bit_span b, bit_span digit, bit_span carry) {
            if (a.size() == 1 && b.size() == 1) {
                const auto product = builder_.and_bits(a.front(), b.front());
                return add_bits(product, digit.front(), carry.empty() ? bit_type {} : carry.front());
            }
            // For m- and n-bit factors the maximum is
            // (2^m-1)(2^n-1) + (2^n-1) + (2^m-1) = 2^(m+n)-1, even for a short last limb.
            const std::array left {combine(a, true)}, right {combine(b, true)};
            auto total = builder_.inner_product(left, right);
            total = total + combine(digit, true) + combine(carry, true);
            return split_limb(std::move(total), a.size() + b.size());
        }
    };

}    // namespace nil::blueprint::r1cs

#endif    // CRYPTO3_BLUEPRINT_R1CS_ARITHMETIC_HPP
