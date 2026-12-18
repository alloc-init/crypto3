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

#ifndef CRYPTO3_PUBKEY_DETAIL_MLKEM_CODEC_HPP
#define CRYPTO3_PUBKEY_DETAIL_MLKEM_CODEC_HPP

#include <cstddef>
#include <cstdint>
#include <span>

#include <nil/crypto3/pubkey/detail/mlkem/polynomial.hpp>

namespace nil::crypto3::pubkey::detail::mlkem {

    // FIPS 203, Section 4.2.1 and Algorithm 5. Pack 12-bit key coefficients
    // directly. For messages and ciphertexts, compress before packing.
    template<std::size_t d>
    constexpr void encode(const polynomial &f, std::span<std::uint8_t, 32 * d> bytes) {
        static_assert(d == 12 || d == du || d == dv || d == 1);
        std::uint32_t buffer = 0;
        std::size_t bits = 0;
        std::size_t offset = 0;
        for (std::uint32_t value : f) {
            if constexpr (d < 12) {
                value = quotient_q((value << d) + q / 2) & ((1U << d) - 1);
            }
            buffer |= value << bits;
            bits += d;
            while (bits >= 8) {
                bytes[offset++] = static_cast<std::uint8_t>(buffer);
                buffer >>= 8;
                bits -= 8;
            }
        }
    }

    // Algorithm 6. Reducing the 12-bit input modulo q loses information, so
    // also report canonicality for the encapsulation key check in Section 7.2.
    // Shorter encodings are always valid and are decompressed as they are read.
    template<std::size_t d>
    [[nodiscard]] constexpr bool decode(std::span<const std::uint8_t, 32 * d> bytes, polynomial &f) {
        static_assert(d == 12 || d == du || d == dv || d == 1);
        std::uint32_t buffer = 0;
        std::size_t bits = 0;
        std::size_t offset = 0;
        bool canonical = true;
        for (auto &coefficient : f) {
            while (bits < d) {
                buffer |= std::uint32_t {bytes[offset++]} << bits;
                bits += 8;
            }
            const auto value = buffer & ((1U << d) - 1);
            buffer >>= d;
            bits -= d;
            if constexpr (d == 12) {
                canonical &= value < q;
                coefficient = reduce_once(value);
            } else {
                coefficient = static_cast<std::uint16_t>((value * q + (1U << (d - 1))) >> d);
            }
        }
        return canonical;
    }

}    // namespace nil::crypto3::pubkey::detail::mlkem

#endif    // CRYPTO3_PUBKEY_DETAIL_MLKEM_CODEC_HPP
