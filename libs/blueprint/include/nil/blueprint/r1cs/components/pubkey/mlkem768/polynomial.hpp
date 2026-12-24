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

#ifndef CRYPTO3_BLUEPRINT_R1CS_COMPONENTS_MLKEM768_POLYNOMIAL_HPP
#define CRYPTO3_BLUEPRINT_R1CS_COMPONENTS_MLKEM768_POLYNOMIAL_HPP

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <set>
#include <span>
#include <stdexcept>
#include <utility>

#include <nil/blueprint/r1cs/components/pubkey/mlkem768/coefficients.hpp>

namespace nil::blueprint::r1cs::components::detail::mlkem {

    // FIPS 203 section 4.3. Evaluating the even and odd coefficients separately
    // at gamma[i] gives a single linear form for each output coefficient.
    struct transform_tables {
        static constexpr std::size_t size = params::n / 2;
        std::uint16_t forward[size][size] {};
        std::uint16_t inverse[size][size] {};

        constexpr transform_tables() {
            constexpr std::uint16_t inv_size = 3303;
            static_assert(size * inv_size % params::q == 1);
            for (std::size_t i = 0; i < size; ++i) {
                const auto root = params::gammas[i];
                // Reversing the order complements the seven reversed bits of i.
                // The two odd exponents then sum to 256, giving reciprocal roots.
                const auto reciprocal = params::gammas[size - 1 - i];
                std::uint32_t power = 1, backward = inv_size;
                for (std::size_t j = 0; j < size; ++j) {
                    forward[i][j] = power;
                    inverse[j][i] = backward;
                    power = power * root % params::q;
                    backward = backward * reciprocal % params::q;
                }
            }
        }
    };
    inline constexpr transform_tables tables {};

    // One instance per live builder pass. The set records exactly the wires whose
    // range has already been established by this instance.
    template<typename Builder>
    class polynomial_arithmetic {
        using value_type = typename Builder::value_type;
        using variable_type = typename Builder::variable_type;
        using combination_type = typename Builder::combination_type;
        using polynomial_type = polynomial<Builder>;
        using vector_view = std::span<const polynomial_type, params::k>;
        using weighted_wire = std::pair<variable_type, std::uint16_t>;
        static constexpr std::uint64_t max_coefficient = params::q - 1;

        // The largest dot product before reduction is at most 3 * (q-1)^2 * q.
        // Even rounding the quotient bound up to a full bit width stays below 2^40.
        static_assert(arithmetic<typename Builder::field_type>::field_bits > 40);

    public:
        explicit polynomial_arithmetic(Builder &builder) : builder_(builder) {
        }

        polynomial_type add(const polynomial_type &a, const polynomial_type &b) {
            check_operands({&a, 1}, {&b, 1});
            polynomial_type result;
            for (std::size_t i = 0; i < result.size(); ++i) {
                const std::array sum {weighted_wire {a[i], 1}, weighted_wire {b[i], 1}};
                result[i] = reduce(sum, 2 * max_coefficient);
            }
            return result;
        }

        polynomial_type ntt(const polynomial_type &a) {
            return transform(a, tables.forward);
        }

        polynomial_type inverse_ntt(const polynomial_type &a) {
            return transform(a, tables.inverse);
        }

        polynomial_type multiply_ntts(const polynomial_type &a, const polynomial_type &b) {
            return dot({&a, 1}, {&b, 1});
        }

        polynomial_type dot_ntts(vector_view a, vector_view b) {
            return dot(a, b);
        }

    private:
        Builder &builder_;
        std::set<std::size_t> checked_;

        void check_coefficient(variable_type wire) {
            if (wire.index == 0 || checked_.contains(wire.index)) {
                return;
            }
            const auto bits = allocate_bits(builder_, 12, [&] { return read_coefficient(builder_, wire); });
            check_canonical(builder_, bits, wire);
            checked_.insert(wire.index);
        }

        void check_operands(std::span<const polynomial_type> left, std::span<const polynomial_type> right = {}) {
            // Check both sets of indices before the first range check allocates wires.
            validate_polynomials(builder_, left);
            validate_polynomials(builder_, right);
            for (const auto operands : {left, right}) {
                for (const auto &poly : operands) {
                    for (const auto wire : poly) {
                        check_coefficient(wire);
                    }
                }
            }
        }

        variable_type reduce(std::span<const weighted_wire> sum, std::uint64_t maximum) {
            std::uint64_t total = 0;
            const auto remainder = builder_.allocate([&] {
                // Each term is either a checked coefficient or a product of two such coefficients.
                for (auto [wire, weight] : sum) {
                    total += weight * static_cast<std::uint64_t>(builder_.value(wire).to_integral());
                }
                if (total > maximum) {
                    throw std::logic_error("Incorrect ML-KEM polynomial bound");
                }
                return value_type {total % params::q};
            });
            check_coefficient(remainder);
            const auto quotient =
                allocate_bits(builder_, std::bit_width(maximum / params::q), [&] { return total / params::q; });
            builder_.enforce([&] {
                combination_type numerator;
                numerator.terms.reserve(sum.size());
                for (auto [wire, weight] : sum) {
                    numerator.add_term(wire, value_type {weight});
                }
                const auto packed = arithmetic(builder_).pack_le(quotient);
                return typename Builder::constraint_type {
                    numerator, variable_type {0}, combination_type {remainder} + packed * value_type {params::q}};
            });
            return remainder;
        }

        polynomial_type transform(const polynomial_type &a, const auto &weights) {
            check_operands({&a, 1});
            polynomial_type result;
            constexpr auto size = transform_tables::size;
            for (std::size_t i = 0; i < size; ++i) {
                for (std::size_t parity = 0; parity < 2; ++parity) {
                    std::array<weighted_wire, size> sum;
                    for (std::size_t j = 0; j < size; ++j) {
                        sum[j] = {a[2 * j + parity], weights[i][j]};
                    }
                    result[2 * i + parity] = reduce(sum, size * max_coefficient * max_coefficient);
                }
            }
            return result;
        }

        polynomial_type dot(std::span<const polynomial_type> a, std::span<const polynomial_type> b) {
            check_operands(a, b);
            polynomial_type result;
            for (std::size_t i = 0; i < params::n / 2; ++i) {
                const auto lo = 2 * i, hi = lo + 1;
                std::array<weighted_wire, 2 * params::k> even, odd;
                // Multiply each pair in F_q[X] / (X^2 - gamma[i]) and reduce once per output.
                for (std::size_t j = 0; j < a.size(); ++j) {
                    even[2 * j] = {builder_.multiply(a[j][lo], b[j][lo]), 1};
                    even[2 * j + 1] = {builder_.multiply(a[j][hi], b[j][hi]), params::gammas[i]};
                    odd[2 * j] = {builder_.multiply(a[j][lo], b[j][hi]), 1};
                    odd[2 * j + 1] = {builder_.multiply(a[j][hi], b[j][lo]), 1};
                }
                const auto bound = a.size() * max_coefficient * max_coefficient;
                result[lo] = reduce(std::span {even}.first(2 * a.size()), bound * (1 + params::gammas[i]));
                result[hi] = reduce(std::span {odd}.first(2 * a.size()), 2 * bound);
            }
            return result;
        }
    };
}    // namespace nil::blueprint::r1cs::components::detail::mlkem

#endif    // CRYPTO3_BLUEPRINT_R1CS_COMPONENTS_MLKEM768_POLYNOMIAL_HPP
