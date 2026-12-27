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

#ifndef CRYPTO3_BLUEPRINT_R1CS_COMPONENTS_MLKEM768_CODEC_HPP
#define CRYPTO3_BLUEPRINT_R1CS_COMPONENTS_MLKEM768_CODEC_HPP

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>

#include <nil/blueprint/r1cs/components/pubkey/mlkem768/coefficients.hpp>

namespace nil::blueprint::r1cs::components::detail::mlkem {

    template<typename Builder>
    class codec {
        using byte_type = typename Builder::byte_type;
        using bit_type = typename Builder::bit_type;
        using variable_type = typename Builder::variable_type;
        using value_type = typename Builder::value_type;
        using combination_type = typename Builder::combination_type;
        using polynomial_type = polynomial<Builder>;

        // Even an 11-bit quotient multiplied by q, plus the remainder, fits in 23 bits.
        static_assert(arithmetic<typename Builder::field_type>::field_bits > 23);

    public:
        static constexpr std::size_t polynomial_bytes = params::n * 12 / 8;

        explicit codec(Builder &builder) : builder_(builder) {
        }

        // FIPS 203 section 7.2. Check the original 12 bits before any reduction modulo q.
        polynomial_type decode_public_key_polynomial(std::span<const byte_type, polynomial_bytes> bytes) {
            validate_bytes(builder_, bytes);
            polynomial_type result;
            for (std::size_t i = 0; i < result.size(); ++i) {
                std::array<bit_type, 12> bits;
                for (std::size_t j = 0; j < bits.size(); ++j) {
                    const auto pos = bits.size() * i + j;
                    bits[j] = builder_.bit(bytes[pos / 8][pos % 8]);
                }
                check_canonical(builder_, bits);
                const auto packed = arithmetic(builder_).pack_le(bits);
                result[i] = builder_.allocate([&] {
                    const auto value = builder_.evaluate(packed);
                    if (value.to_integral() >= params::q) {
                        throw std::invalid_argument("Noncanonical ML-KEM encapsulation key");
                    }
                    return value;
                });
                builder_.assert_equal(packed, result[i]);
            }
            return result;
        }

        std::array<byte_type, polynomial_bytes> encode_public_key_polynomial(const polynomial_type &poly) {
            validate_polynomials(builder_, {&poly, 1});
            std::array<byte_type, polynomial_bytes> bytes;
            for (std::size_t i = 0; i < poly.size(); ++i) {
                const auto bits = encode_coefficient(poly[i]);
                write_bits(bytes, i * bits.size(), bits);
            }
            return bytes;
        }

        template<std::size_t D>
        std::array<byte_type, params::n * D / 8> compress(const polynomial_type &poly) {
            static_assert(D == params::du || D == params::dv);
            validate_polynomials(builder_, {&poly, 1});
            constexpr std::uint32_t scale = 1U << D;
            std::array<byte_type, params::n * D / 8> bytes;
            for (std::size_t i = 0; i < poly.size(); ++i) {
                (void)encode_coefficient(poly[i]);
                // q is odd. Adding floor(q/2) before division rounds to the nearest integer.
                // The quotient can reach 2^D, so retain its high bit for the equation only.
                std::uint32_t numerator = 0;
                const auto quotient = allocate_bits(builder_, D + 1, [&] {
                    numerator = scale * read_coefficient(builder_, poly[i]) + params::q / 2;
                    return numerator / params::q;
                });
                const auto remainder = allocate_bits(builder_, 12, [&] { return numerator % params::q; });
                check_canonical(builder_, remainder);
                builder_.enforce([&] {
                    arithmetic ops(builder_);
                    const auto rounded = combination_type {poly[i] * value_type {scale}} + value_type {params::q / 2};
                    return typename Builder::constraint_type {ops.pack_le(quotient), value_type {params::q},
                                                              rounded - ops.pack_le(remainder)};
                });
                write_bits(bytes, i * D, std::span {quotient}.first(D));
            }
            return bytes;
        }

        // Decompress_1(ByteDecode_1(m)) maps each input bit to 0 or 1665.
        polynomial_type decode_message(std::span<const byte_type, params::seed_bytes> message) {
            validate_bytes(builder_, message);
            polynomial_type result;
            for (std::size_t i = 0; i < result.size(); ++i) {
                const auto bit = builder_.bit(message[i / 8][i % 8]);
                result[i] = builder_.multiply(bit.expression(), value_type {(params::q + 1) / 2});
            }
            return result;
        }

    private:
        Builder &builder_;

        auto encode_coefficient(variable_type wire) {
            auto bits = allocate_bits(builder_, 12, [&] { return read_coefficient(builder_, wire); });
            check_canonical(builder_, bits);
            builder_.assert_equal(arithmetic(builder_).pack_le(bits), wire);
            return bits;
        }

        void write_bits(std::span<byte_type> bytes, std::size_t offset, std::span<const bit_type> bits) {
            for (const auto &bit : bits) {
                bytes[offset / 8][offset % 8] = builder_.materialize(bit);
                ++offset;
            }
        }
    };
}    // namespace nil::blueprint::r1cs::components::detail::mlkem

#endif    // CRYPTO3_BLUEPRINT_R1CS_COMPONENTS_MLKEM768_CODEC_HPP
