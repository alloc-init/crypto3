//---------------------------------------------------------------------------//
// Copyright (c) 2026 Alloc Init Labs Inc.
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

#ifndef CRYPTO3_PUBKEY_DETAIL_MLKEM_POLYNOMIAL_HPP
#define CRYPTO3_PUBKEY_DETAIL_MLKEM_POLYNOMIAL_HPP

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace nil::crypto3::pubkey::detail::mlkem {

    // FIPS 203, Table 2. All polynomial inputs and outputs use canonical residues.
    inline constexpr std::size_t n = 256;
    inline constexpr std::uint16_t q = 3329;
    inline constexpr std::size_t k = 3;
    inline constexpr std::size_t du = 10;
    inline constexpr std::size_t dv = 4;
    inline constexpr std::size_t seed_bytes = 32;
    inline constexpr std::size_t public_key_bytes = k * n * 12 / 8 + seed_bytes;

    using seed_view = std::span<const std::uint8_t, seed_bytes>;
    using public_key_view = std::span<const std::uint8_t, public_key_bytes>;
    using polynomial = std::array<std::uint16_t, n>;
    using polynomial_vector = std::array<polynomial, k>;

    // For 0 <= x < q^2, round the reciprocal up. The quotient error is less
    // than q^2 / 2^36 < 1/q, so truncation gives exactly floor(x/q).
    constexpr std::uint32_t quotient_q(std::uint32_t x) {
        constexpr auto scale = std::uint64_t {1} << 36;
        static_assert(std::uint64_t {q} * q * q < scale);
        constexpr auto reciprocal = (scale + q - 1) / q;
        return static_cast<std::uint32_t>((x * reciprocal) >> 36);
    }

    // For 0 <= x < 2q, the high bit records underflow on subtracting q.
    constexpr std::uint16_t reduce_once(std::uint32_t x) {
        const std::uint32_t difference = x - q;
        return static_cast<std::uint16_t>(difference + (difference >> 31) * q);
    }

    constexpr std::uint16_t multiply(std::uint16_t a, std::uint16_t b) {
        const std::uint32_t product = std::uint32_t {a} * b;
        return static_cast<std::uint16_t>(product - quotient_q(product) * q);
    }

    constexpr void add(polynomial &acc, const polynomial &rhs) {
        for (std::size_t i = 0; i < n; ++i) {
            acc[i] = reduce_once(acc[i] + rhs[i]);
        }
    }

    // FIPS 203, Appendix A. Store 17^i at BitRev7(i) since reversal is an involution.
    inline constexpr auto zetas = [] {
        std::array<std::uint16_t, n / 2> roots {};
        std::uint16_t power = 1;
        for (std::size_t i = 0; i < roots.size(); ++i) {
            std::size_t index = 0;
            for (unsigned bit = 0; bit < 7; ++bit) {
                index = 2 * index + ((i >> bit) & 1);
            }
            roots[index] = power;
            power = multiply(power, 17);
        }
        return roots;
    }();

    // The factors of X^256 + 1 are X^2 - 17^(2*BitRev7(i) + 1).
    inline constexpr auto gammas = [] {
        auto factors = zetas;
        for (auto &factor : factors) {
            factor = multiply(17, multiply(factor, factor));
        }
        return factors;
    }();

    // Algorithms 9 and 10 stop at pairs of coefficients in each quadratic factor.
    constexpr void ntt(polynomial &f) {
        std::size_t index = 1;
        for (std::size_t length = n / 2; length >= 2; length /= 2) {
            for (std::size_t start = 0; start < n; start += 2 * length) {
                const auto zeta = zetas[index++];
                for (std::size_t j = start; j < start + length; ++j) {
                    const auto t = multiply(zeta, f[j + length]);
                    f[j + length] = reduce_once(f[j] + std::uint32_t {q} - t);
                    f[j] = reduce_once(f[j] + t);
                }
            }
        }
    }

    constexpr void inverse_ntt(polynomial &f) {
        std::size_t index = n / 2;
        for (std::size_t length = 2; length <= n / 2; length *= 2) {
            for (std::size_t start = 0; start < n; start += 2 * length) {
                const auto zeta = zetas[--index];
                for (std::size_t j = start; j < start + length; ++j) {
                    const auto t = f[j];
                    f[j] = reduce_once(t + f[j + length]);
                    f[j + length] = multiply(zeta, reduce_once(f[j + length] + std::uint32_t {q} - t));
                }
            }
        }
        constexpr std::uint16_t inv_size = 3303;
        static_assert(inv_size * (n / 2) % q == 1);
        for (auto &coefficient : f) {
            coefficient = multiply(coefficient, inv_size);
        }
    }

    // Algorithms 11 and 12. Accumulate each product directly into a dot product.
    constexpr void multiply_add_ntts(polynomial &acc, const polynomial &a, const polynomial &b) {
        for (std::size_t i = 0; i < n; i += 2) {
            const auto constant =
                reduce_once(multiply(a[i], b[i]) + multiply(gammas[i / 2], multiply(a[i + 1], b[i + 1])));
            const auto linear = reduce_once(multiply(a[i], b[i + 1]) + multiply(a[i + 1], b[i]));
            acc[i] = reduce_once(acc[i] + constant);
            acc[i + 1] = reduce_once(acc[i + 1] + linear);
        }
    }

}    // namespace nil::crypto3::pubkey::detail::mlkem

#endif    // CRYPTO3_PUBKEY_DETAIL_MLKEM_POLYNOMIAL_HPP
