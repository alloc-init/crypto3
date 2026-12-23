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

#ifndef CRYPTO3_BLUEPRINT_R1CS_COMPONENTS_SHA256_HPP
#define CRYPTO3_BLUEPRINT_R1CS_COMPONENTS_SHA256_HPP

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <stdexcept>
#include <vector>

#include <nil/crypto3/hash/detail/sha2/sha2_policy.hpp>
#include <nil/blueprint/r1cs/arithmetic.hpp>

namespace nil::blueprint::r1cs::components {

    /**
     * SHA-256 of a constant prefix followed by a fixed number of input bytes.
     * Bytes are in message or digest order, with the least significant bit first within each byte.
     * Wire zero denotes the constant one. Returned wires can be used directly by subsequent gadgets.
     */
    template<typename FieldType>
    class sha256 {
    public:
        using field_type = FieldType;
        using value_type = typename field_type::value_type;
        using variable_type = typename circuit_builder<field_type>::variable_type;
        using byte_type = typename circuit_builder<field_type>::byte_type;
        using digest_type = std::array<byte_type, 32>;

        /** Append SHA-256 to a live constraint or witness pass, checking even repeated input wires. */
        template<typename ConstraintSystem>
        static digest_type hash(circuit_builder<field_type, ConstraintSystem> &builder,
                                std::span<const std::uint8_t> prefix, std::span<const byte_type> input) {
            constexpr auto max_size = std::numeric_limits<std::uint64_t>::max() / 8;
            if (prefix.size() > max_size || input.size() > max_size - prefix.size()) {
                throw std::length_error("SHA-256 message too large");
            }
            // Check all input wires against the initial allocation before appending any bits.
            for (const auto &byte : input) {
                for (auto wire : byte) {
                    builder.validate_bit_input(wire);
                }
            }

            // The reference circuit binds a single zero and checks every input before compression.
            const auto zero = builder.fixed_bit(false);
            std::vector<typename compression<ConstraintSystem>::byte_bits> bytes(input.size());
            for (std::size_t i = 0; i < input.size(); ++i) {
                for (std::size_t j = 0; j < 8; ++j) {
                    bytes[i][j] = builder.bit(input[i][j]);
                }
            }
            return compression<ConstraintSystem> {builder, zero}.digest(prefix, bytes);
        }

        /** Append the constraints, including Booleanity for every input wire allocated by the caller. */
        template<typename ConstraintSystem>
        static digest_type generate_constraints(ConstraintSystem &circuit, std::span<const std::uint8_t> prefix,
                                                std::span<const byte_type> input) {
            circuit_builder<field_type, ConstraintSystem> builder(circuit);
            return hash(builder, prefix, input);
        }

        /**
         * Start with the assignments for exactly the preceding variables, excluding wire zero.
         * Append the intermediate bits in constraint order, returning the same digest wires.
         * The primary and auxiliary assignments must be disjoint. All input spans must
         * remain valid while the auxiliary vector grows.
         */
        static digest_type generate_witness(std::span<const value_type> primary,
                                            crypto3::zk::snark::r1cs_auxiliary_input<field_type> &auxiliary,
                                            std::span<const std::uint8_t> prefix, std::span<const byte_type> input) {
            circuit_builder<field_type> builder(primary, auxiliary);
            return hash(builder, prefix, input);
        }

    private:
        template<typename ConstraintSystem>
        struct compression {
            using builder_type = circuit_builder<field_type, ConstraintSystem>;
            using bit_type = typename builder_type::bit_type;
            using byte_bits = std::array<bit_type, 8>;
            using word_type = std::array<bit_type, 32>;
            using state_type = std::array<word_type, 8>;

            builder_type &builder;
            bit_type zero;

            template<std::size_t N>
            std::array<bit_type, N> literal(std::uint64_t value) const {
                std::array<bit_type, N> result;
                for (std::size_t i = 0; i < N; ++i) {
                    result[i] = (value >> i) & 1 ? bit_type::constant(true) : zero;
                }
                return result;
            }

            // Match the reference layout. Equal bits and the fixed zero fold. XOR with
            // one and a variable still allocates a positive output wire.
            bit_type xor_bits(bit_type x, bit_type y) {
                if (x == y) {
                    return zero;
                }
                if (x == zero || y == zero) {
                    return x == zero ? y : x;
                }
                return builder.xor_gate(x, y);
            }

            bit_type select(bit_type choice, bit_type yes, bit_type no) {
                return choice == zero ? no : builder.select(choice, yes, no);
            }

            // The third term is a logical right shift in the message schedule and a rotation in the rounds.
            word_type sigma(const word_type &word, unsigned a, unsigned b, unsigned c, bool shift) {
                word_type result;
                for (unsigned i = 0; i < 32; ++i) {
                    const auto third = shift && i + c >= 32 ? zero : word[(i + c) % 32];
                    result[i] = xor_bits(xor_bits(word[(i + a) % 32], word[(i + b) % 32]), third);
                }
                return result;
            }

            template<std::size_t N>
            word_type sum(const word_type (&words)[N]) {
                using arithmetic_type = arithmetic<field_type, ConstraintSystem>;
                constexpr auto width = 32 + std::bit_width(N - 1);
                // The full sum, including all carry bits, must fit below the characteristic.
                static_assert(arithmetic_type::field_bits > width);
                const bool fixed = std::ranges::all_of(words, [&](const auto &word) {
                    return std::ranges::all_of(word, [&](const auto &bit) { return bit.is_constant() || bit == zero; });
                });
                const auto total = [&] {
                    std::uint64_t value = 0;
                    for (const auto &word : words) {
                        for (std::size_t i = 0; i < word.size(); ++i) {
                            const bool bit = fixed ? word[i] == bit_type::constant(true) : builder.value(word[i]);
                            value += std::uint64_t {bit} << i;
                        }
                    }
                    return value;
                };
                if (fixed) {
                    return literal<32>(total());
                }

                std::array<bit_type, width> bits;
                std::uint64_t value = 0;
                for (std::size_t i = 0; i < width; ++i) {
                    bits[i] = builder.allocate_bit([&] {
                        if (i == 0) {
                            value = total();
                        }
                        return (value >> i) & 1;
                    });
                }
                // The reference places the whole residual on the left of a single row.
                builder.enforce([&] {
                    arithmetic_type ops(builder);
                    typename builder_type::combination_type inputs;
                    for (const auto &word : words) {
                        inputs = inputs + ops.pack_le(word);
                    }
                    return typename builder_type::constraint_type {inputs - ops.pack_le(bits), variable_type {0},
                                                                   value_type::zero()};
                });
                word_type low;
                std::copy_n(bits.begin(), low.size(), low.begin());
                return low;
            }

            void compress(state_type &state, const std::array<byte_bits, 64> &block) {
                // SHA-256 interprets each four-byte group as a big-endian word.
                std::array<word_type, 64> w;
                for (std::size_t i = 0; i < 16; ++i) {
                    for (std::size_t j = 0; j < 4; ++j) {
                        const auto &byte = block[4 * i + 3 - j];
                        std::ranges::copy(byte, w[i].begin() + 8 * j);
                    }
                }
                for (std::size_t i = 16; i < w.size(); ++i) {
                    const auto s0 = sigma(w[i - 15], 7, 18, 3, true);
                    const auto s1 = sigma(w[i - 2], 17, 19, 10, true);
                    w[i] = sum({w[i - 16], s0, w[i - 7], s1});
                }

                auto working = state;
                const auto &constants = crypto3::block::detail::shacal2_policy<256>::constants;
                for (std::size_t i = 0; i < w.size(); ++i) {
                    const auto &[a, b, c, d, e, f, g, h] = working;
                    word_type choose, majority;
                    for (std::size_t j = 0; j < 32; ++j) {
                        choose[j] = select(e[j], f[j], g[j]);
                        majority[j] = select(xor_bits(a[j], b[j]), c[j], b[j]);
                    }
                    const auto t1 = sum({h, sigma(e, 6, 11, 25, false), choose, literal<32>(constants[i]), w[i]});
                    const auto t2 = sum({sigma(a, 2, 13, 22, false), majority});
                    working = {sum({t1, t2}), a, b, c, sum({d, t1}), e, f, g};
                }
                for (std::size_t i = 0; i < state.size(); ++i) {
                    state[i] = sum({state[i], working[i]});
                }
            }

            digest_type digest(std::span<const std::uint8_t> prefix, std::span<const byte_bits> input) {
                state_type state;
                const auto &iv = crypto3::hashes::detail::sha2_policy<256>::iv_generator {}();
                for (std::size_t i = 0; i < state.size(); ++i) {
                    state[i] = literal<32>(iv[i]);
                }
                // Append the 1 bit, zero padding, and the big-endian 64-bit message length in bits.
                const std::uint64_t size = static_cast<std::uint64_t>(prefix.size()) + input.size();
                const std::uint64_t padded = (size + 9 + 63) & ~std::uint64_t {63};
                for (std::uint64_t base = 0; base < padded; base += 64) {
                    std::array<byte_bits, 64> block;
                    for (std::size_t i = 0; i < block.size(); ++i) {
                        const auto pos = base + i;
                        if (pos < prefix.size()) {
                            block[i] = literal<8>(prefix[pos]);
                        } else if (pos < size) {
                            block[i] = input[pos - prefix.size()];
                        } else if (pos >= padded - 8) {
                            block[i] = literal<8>((size * 8) >> (8 * (padded - 1 - pos)));
                        } else {
                            block[i] = literal<8>(pos == size ? 0x80 : 0);
                        }
                    }
                    compress(state, block);
                }
                digest_type result;
                for (std::size_t i = 0; i < result.size(); ++i) {
                    for (std::size_t j = 0; j < 8; ++j) {
                        result[i][j] = builder.materialize(state[i / 4][8 * (3 - i % 4) + j]);
                    }
                }
                return result;
            }
        };
    };

}    // namespace nil::blueprint::r1cs::components

#endif    // CRYPTO3_BLUEPRINT_R1CS_COMPONENTS_SHA256_HPP
