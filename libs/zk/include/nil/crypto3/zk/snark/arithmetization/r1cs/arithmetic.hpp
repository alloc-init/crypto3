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

#ifndef CRYPTO3_ZK_R1CS_ARITHMETIC_HPP
#define CRYPTO3_ZK_R1CS_ARITHMETIC_HPP

#include <bit>
#include <concepts>
#include <cstddef>
#include <limits>
#include <span>
#include <stdexcept>
#include <type_traits>
#include <utility>
#include <vector>

#include <boost/multiprecision/integer.hpp>

#include <nil/crypto3/zk/snark/arithmetization/bit_comparison.hpp>
#include <nil/crypto3/zk/snark/arithmetization/r1cs/builder.hpp>

namespace nil::crypto3::zk::snark {

    namespace detail {
        template<typename Integer>
        concept r1cs_bound = !std::same_as<std::remove_cvref_t<Integer>, bool> && requires(const Integer &bound) {
            boost::multiprecision::msb(bound);
            boost::multiprecision::lsb(bound);
            boost::multiprecision::bit_test(bound, 0);
            // Modular residues can expose bit operations without representing integer bounds.
            requires std::numeric_limits<std::remove_cvref_t<Integer>>::is_integer ||
                         (boost::multiprecision::is_number_expression<std::remove_cvref_t<Integer>>::value &&
                          std::numeric_limits<typename std::remove_cvref_t<Integer>::result_type>::is_integer);
        };
    }    // namespace detail

    /**
     * Unsigned, little-endian operations on a live R1CS builder. Bit vectors must be nonempty
     * and belong to this circuit pass. Binary integer operations require equal widths. They
     * work bit by bit, so their widths can exceed the field width. Scalar packing, decomposition
     * and range checks instead accept widths from 1 through the bit length of the prime modulus.
     *
     * @code
     * auto child = builder.scoped("amount");
     * r1cs_arithmetic arithmetic(child);
     * auto x = arithmetic.unpack_le(left, 64);
     * auto y = arithmetic.unpack_le(right, 64);
     * auto sum = arithmetic.add(x, y);
     * child.assert_zero(sum.carry.expression(), "no overflow");
     * arithmetic.assert_less_equal(sum.bits, limit);
     * child.assert_equal(arithmetic.pack_le(sum.bits), output);
     * @endcode
     *
     * Bounds are native or multiprecision integers other than bool. Invalid widths and
     * negative bounds throw std::invalid_argument. Comparisons
     * return checked bits. Assertions constrain the result and the caller checks satisfaction.
     */
    template<typename FieldType, typename ConstraintSystem = r1cs_constraint_system<FieldType>>
    class r1cs_arithmetic {
    public:
        using builder_type = r1cs_builder<FieldType, ConstraintSystem>;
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

        explicit r1cs_arithmetic(r1cs_builder<FieldType, ConstraintSystem> &builder) : builder_(builder) {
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
            check_pair(a, b);
            return compare(a, [&](std::size_t i) { return b[i]; }, false);
        }

        bit_type less_equal(bit_span a, bit_span b) {
            check_pair(a, b);
            return compare(a, [&](std::size_t i) { return b[i]; }, true);
        }

        template<detail::r1cs_bound Integer>
        bit_type less_than(bit_span a, const Integer &bound) {
            return compare_bound(a, bound, false);
        }

        template<detail::r1cs_bound Integer>
        bit_type less_equal(bit_span a, const Integer &bound) {
            return compare_bound(a, bound, true);
        }

        void assert_less_than(bit_span a, bit_span b) {
            builder_.assert_equal(less_than(a, b).expression(), variable_type {0});
        }

        template<detail::r1cs_bound Integer>
        void assert_less_than(bit_span bits, const Integer &bound) {
            validate(bits);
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

        template<detail::r1cs_bound Integer>
        void assert_less_equal(bit_span bits, const Integer &bound) {
            // Comparing directly also works when bound+1 would overflow the host integer.
            builder_.assert_equal(less_equal(bits, bound).expression(), variable_type {0});
        }

        /** a + b + carry_in = bits + 2^n * carry. */
        addition_result add(bit_span a, bit_span b, bit_type carry_in = {}) {
            check_pair(a, b);
            builder_.check_owner(carry_in);
            addition_result result {bits_type(a.size()), carry_in};
            for (std::size_t i = 0; i < a.size(); ++i) {
                const auto [bit, carry] = full_adder(a[i], b[i], result.carry);
                result.bits[i] = bit;
                result.carry = carry;
            }
            return result;
        }

        /** a - b - borrow_in = bits - 2^n * borrow. */
        subtraction_result subtract(bit_span a, bit_span b, bit_type borrow_in = {}) {
            check_pair(a, b);
            builder_.check_owner(borrow_in);
            subtraction_result result {bits_type(a.size()), borrow_in};
            for (std::size_t i = 0; i < a.size(); ++i) {
                const auto [bit, carry] = full_adder(a[i], b[i].negated(), result.borrow.negated());
                result.bits[i] = bit;
                result.borrow = carry.negated();
            }
            return result;
        }

        /** Return all 2n product bits, with the high n bits containing the overflow of an n-bit result. */
        bits_type multiply(bit_span a, bit_span b) {
            check_pair(a, b);
            if (a.size() > bits_type {}.max_size() / 2) {
                throw std::length_error("R1CS product too wide");
            }
            bits_type result(2 * a.size());
            for (std::size_t i = 0; i < b.size(); ++i) {
                bit_type carry;
                for (std::size_t j = 0; j < a.size(); ++j) {
                    const auto partial = builder_.and_bits(a[j], b[i]);
                    const auto [bit, next] = full_adder(result[i + j], partial, carry);
                    result[i + j] = bit;
                    carry = next;
                }
                result[i + a.size()] = carry;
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
            for (const auto &bit : bits) {
                builder_.check_owner(bit);
            }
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

        // Merge repeated wires once, retaining complemented terms as affine expressions.
        static combination_type combine(bit_span bits, bool binary_weights) {
            std::vector<math::linear_term<variable_type>> terms;
            auto weight = value_type::one();
            for (const auto &bit : bits) {
                for (const auto &term : bit.expression()) {
                    terms.emplace_back(term * weight);
                }
                if (binary_weights) {
                    weight += weight;
                }
            }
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
            for_each_bit_comparison(
                bound, bits.size(), field_type::modulus, [&](std::size_t i) { prefix = bits[i]; },
                [&](std::size_t i) { prefix = builder_.and_bits(prefix, bits[i]); },
                [&](std::size_t first, std::size_t end) {
                    builder_.enforce([&] {
                        const auto sum = combine(bits.subspan(first, end - first), false);
                        return constraint_type {prefix.expression(), sum, value_type::zero()};
                    });
                });
        }

        template<typename RightBit>
        bit_type compare(bit_span a, RightBit right_bit, bool inclusive) {
            // The most significant differing bit decides. Equality preserves the initial predicate.
            auto result = bit_type::constant(inclusive);
            for (std::size_t i = 0; i < a.size(); ++i) {
                const auto rhs = right_bit(i);
                const auto different = builder_.xor_bits(a[i], rhs);
                result = builder_.select(different, rhs, result);
            }
            return result;
        }

        template<typename Integer>
        bit_type compare_bound(bit_span a, const Integer &bound, bool inclusive) {
            validate(a);
            check_bound(bound);
            if (bound != 0 && boost::multiprecision::msb(bound) >= a.size()) {
                return bit_type::constant(true);
            }
            return compare(
                a, [&](std::size_t i) { return bit_type::constant(boost::multiprecision::bit_test(bound, i)); },
                inclusive);
        }

        std::pair<bit_type, bit_type> full_adder(bit_type a, bit_type b, bit_type carry) {
            const auto different = builder_.xor_bits(a, b);
            const auto low = builder_.xor_bits(different, carry);
            return {low, builder_.select(different, carry, a)};
        }
    };

}    // namespace nil::crypto3::zk::snark

#endif    // CRYPTO3_ZK_R1CS_ARITHMETIC_HPP
