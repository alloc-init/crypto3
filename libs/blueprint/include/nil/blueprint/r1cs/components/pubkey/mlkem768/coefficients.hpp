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

#ifndef CRYPTO3_BLUEPRINT_R1CS_COMPONENTS_MLKEM768_COEFFICIENTS_HPP
#define CRYPTO3_BLUEPRINT_R1CS_COMPONENTS_MLKEM768_COEFFICIENTS_HPP

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <vector>

#include <nil/blueprint/r1cs/arithmetic.hpp>
#include <nil/crypto3/pubkey/detail/mlkem/polynomial.hpp>

namespace nil::blueprint::r1cs::components::detail::mlkem {

    namespace params = crypto3::pubkey::detail::mlkem;

    template<typename Builder>
    using polynomial = std::array<typename Builder::variable_type, params::n>;

    template<typename Builder>
    void validate_bytes(const Builder &builder, std::span<const typename Builder::byte_type> bytes) {
        for (const auto &byte : bytes) {
            for (const auto bit : byte) {
                builder.validate_bit_input(bit);
            }
        }
    }

    template<typename Builder>
    void validate_polynomials(const Builder &builder, std::span<const polynomial<Builder>> inputs) {
        const auto allocated = builder.num_variables();
        for (const auto &poly : inputs) {
            for (const auto wire : poly) {
                if (wire.index > allocated) {
                    throw std::invalid_argument("Unallocated ML-KEM coefficient");
                }
            }
        }
    }

    // Some equations bind a bit decomposition after allocating other wires, or use its
    // packed value as one term in a larger expression. The caller supplies that equation.
    template<typename Builder, typename Assignment>
    auto allocate_bits(Builder &builder, std::size_t width, Assignment assignment) {
        std::vector<typename Builder::bit_type> bits;
        bits.reserve(width);
        std::uint64_t value = 0;
        for (std::size_t i = 0; i < width; ++i) {
            bits.emplace_back(builder.allocate_bit([&] {
                if (i == 0) {
                    value = assignment();
                }
                return (value >> i) & 1;
            }));
        }
        return bits;
    }

    template<typename Builder>
    std::uint32_t read_coefficient(const Builder &builder, typename Builder::variable_type wire) {
        const auto value = builder.value(wire).to_integral();
        if (value >= params::q) {
            throw std::invalid_argument("Noncanonical ML-KEM coefficient");
        }
        return static_cast<std::uint32_t>(value);
    }

    // q - 1 = 0xd00. If bits 11 and 10 are both set, bit 9 must be clear.
    // In that case setting bit 8 also requires the entire low byte to be zero.
    template<typename Builder>
    void check_canonical(Builder &builder, std::span<const typename Builder::bit_type> bits,
                         std::optional<typename Builder::variable_type> source = {}) {
        using value_type = typename Builder::value_type;
        const auto prefix = builder.allocate([&] {
            return builder.value(bits[11]) && builder.value(bits[10]) ? value_type::one() : value_type::zero();
        });
        const auto top =
            builder.allocate([&] { return builder.value(bits[8]) ? builder.value(prefix) : value_type::zero(); });
        // Polynomial range checks bind the source before the selector equations.
        // The codec binds its packed output after checking canonicality.
        arithmetic ops(builder);
        if (source) {
            builder.assert_equal(*source, ops.pack_le(bits));
        }
        builder.enforce(bits[11].expression(), bits[10].expression(), prefix);
        builder.enforce(prefix, bits[9].expression(), value_type::zero());
        builder.enforce(prefix, bits[8].expression(), top);
        builder.enforce(top, ops.pack_le(bits.first(8)), value_type::zero());
    }
}    // namespace nil::blueprint::r1cs::components::detail::mlkem

#endif    // CRYPTO3_BLUEPRINT_R1CS_COMPONENTS_MLKEM768_COEFFICIENTS_HPP
