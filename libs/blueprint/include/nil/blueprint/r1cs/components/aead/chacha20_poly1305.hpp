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

#ifndef CRYPTO3_BLUEPRINT_R1CS_COMPONENTS_CHACHA20_POLY1305_HPP
#define CRYPTO3_BLUEPRINT_R1CS_COMPONENTS_CHACHA20_POLY1305_HPP

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

#include <boost/multiprecision/cpp_int.hpp>

#include <nil/crypto3/mac/poly1305.hpp>
#include <nil/crypto3/stream/detail/chacha/chacha_policy.hpp>
#include <nil/blueprint/r1cs/arithmetic.hpp>

namespace nil::blueprint::r1cs::components {

    /**
     * RFC 8439 recipient encryption with a fixed zero 96-bit nonce. The caller must supply
     * a fresh 256-bit key for every packet. Key uniqueness is a protocol-level requirement.
     * The associated data is exactly 32 bytes and the plaintext is exactly 40 bytes.
     * Byte wires are least significant bit first. Wire zero is the constant one.
     *
     * The output is the 40-byte ciphertext followed by its 16-byte authentication tag.
     * Bind the entire packet to public inputs or pass all 56 bytes to a subsequent gadget.
     */
    template<typename FieldType>
    class chacha20_poly1305 {
    public:
        using field_type = FieldType;
        using value_type = typename field_type::value_type;
        using variable_type = typename circuit_builder<field_type>::variable_type;
        using byte_type = typename circuit_builder<field_type>::byte_type;
        using key_type = std::array<byte_type, 32>;
        using aad_type = std::array<byte_type, 32>;
        using plaintext_type = std::array<byte_type, 40>;
        using packet_type = std::array<byte_type, 56>;

        /** Append encryption to a live constraint or witness pass. All input wires must already exist. */
        template<typename ConstraintSystem>
        static packet_type encrypt(circuit_builder<field_type, ConstraintSystem> &builder,
                                   std::span<const byte_type, 32> key, std::span<const byte_type, 32> aad,
                                   std::span<const byte_type, 40> plaintext) {
            // Reject forward references in any input before the first allocation.
            const std::array<std::span<const byte_type>, 3> inputs {key, aad, plaintext};
            for (auto bytes : inputs) {
                for (const auto &byte : bytes) {
                    for (auto wire : byte) {
                        builder.validate_bit_input(wire);
                    }
                }
            }

            encryption<ConstraintSystem> circuit {builder, builder.fixed_bit(false)};
            const auto key_bits = circuit.input(key);
            const auto aad_bits = circuit.input(aad);
            const auto plain_bits = circuit.input(plaintext);
            return circuit.packet(key_bits, aad_bits, plain_bits);
        }

        /** Append constraints to an R1CS system or a streaming row consumer. */
        template<typename ConstraintSystem>
        static packet_type generate_constraints(ConstraintSystem &system, std::span<const byte_type, 32> key,
                                                std::span<const byte_type, 32> aad,
                                                std::span<const byte_type, 40> plaintext) {
            circuit_builder<field_type, ConstraintSystem> builder(system);
            return encrypt(builder, key, aad, plaintext);
        }

        /**
         * Start with the assignments for all preceding variables except wire zero. Keep primary
         * and auxiliary storage disjoint. Append the witness in constraint order and return the
         * same packet wires.
         */
        static packet_type generate_witness(std::span<const value_type> primary,
                                            crypto3::zk::snark::r1cs_auxiliary_input<field_type> &auxiliary,
                                            std::span<const byte_type, 32> key, std::span<const byte_type, 32> aad,
                                            std::span<const byte_type, 40> plaintext) {
            circuit_builder<field_type> builder(primary, auxiliary);
            return encrypt(builder, key, aad, plaintext);
        }

    private:
        template<typename ConstraintSystem>
        struct encryption {
            using builder_type = circuit_builder<field_type, ConstraintSystem>;
            using arithmetic_type = arithmetic<field_type, ConstraintSystem>;
            using bit_type = typename builder_type::bit_type;
            using bit_span = typename builder_type::bit_span;
            using combination_type = typename builder_type::combination_type;
            using constraint_type = typename builder_type::constraint_type;
            using integer_type = boost::multiprecision::int512_t;

            template<std::size_t Width>
            using bits = std::array<bit_type, Width>;
            using word_type = bits<32>;
            using residue_type = bits<130>;

            // Each Poly1305 limb product is below 2^161 and each signed carry times
            // the radix has magnitude at most 2^163. Leave room for every term in a row.
            static_assert(arithmetic_type::field_bits > 170);

            builder_type &builder;
            bit_type zero;
            arithmetic_type ops {builder};

            template<std::size_t N>
            bits<8 * N> input(std::span<const byte_type, N> bytes) {
                bits<8 * N> result;
                for (std::size_t i = 0; i < N; ++i) {
                    for (std::size_t j = 0; j < 8; ++j) {
                        result[8 * i + j] = builder.bit(bytes[i][j]);
                    }
                }
                return result;
            }

            template<std::size_t Width>
            bits<Width> literal(std::uint32_t value = 0) const {
                bits<Width> result;
                result.fill(zero);
                for (std::size_t i = 0; i < Width && value; ++i, value >>= 1) {
                    if (value & 1) {
                        result[i] = bit_type::constant(true);
                    }
                }
                return result;
            }

            // Read little-endian bits and split integers only in witness callbacks.
            integer_type integer(bit_span input) const {
                integer_type value = 0;
                for (std::size_t i = 0; i < input.size(); ++i) {
                    if (builder.value(input[i])) {
                        boost::multiprecision::bit_set(value, i);
                    }
                }
                return value;
            }

            template<std::size_t Width, typename Assignment>
            bits<Width> allocate_bits(Assignment assignment) {
                bits<Width> result;
                integer_type value;
                for (std::size_t i = 0; i < Width; ++i) {
                    result[i] = builder.allocate_bit([&] {
                        if (i == 0) {
                            value = assignment();
                        }
                        return boost::multiprecision::bit_test(value, i);
                    });
                }
                return result;
            }

            // The reference circuit allocates the complete sum even for constants, with the
            // sum on the right of the row. Generic word addition may fold input bits.
            template<std::size_t Width>
            bits<Width> sum(bit_span a, bit_span b) {
                const auto wide = allocate_bits<Width>([&] { return integer(a) + integer(b); });
                builder.enforce([&] {
                    return constraint_type {ops.pack_le(a) + ops.pack_le(b), variable_type {0}, ops.pack_le(wide)};
                });
                return wide;
            }

            word_type add(const word_type &a, const word_type &b) {
                const auto wide = sum<33>(a, b);
                word_type low;
                std::copy_n(wide.begin(), low.size(), low.begin());
                return low;
            }

            // Fold only the allocated zero and equal wires. XOR with one still has a positive output.
            bit_type xor_bits(bit_type a, bit_type b) {
                if (a == b) {
                    return zero;
                }
                if (a == zero || b == zero) {
                    return a == zero ? b : a;
                }
                return builder.xor_gate(a, b);
            }

            void xor_rotate(word_type &a, const word_type &b, std::size_t shift) {
                word_type rotated;
                for (std::size_t i = 0; i < a.size(); ++i) {
                    rotated[(i + shift) % a.size()] = xor_bits(a[i], b[i]);
                }
                a = rotated;
            }

            void quarter_round(word_type &a, word_type &b, word_type &c, word_type &d) {
                a = add(a, b);
                xor_rotate(d, a, 16);
                c = add(c, d);
                xor_rotate(b, c, 12);
                a = add(a, b);
                xor_rotate(d, a, 8);
                c = add(c, d);
                xor_rotate(b, c, 7);
            }

            bits<512> chacha_block(const bits<256> &key, std::uint32_t counter) {
                using policy = crypto3::stream::detail::chacha_policy<20, 96, 256>;
                constexpr auto sigma = policy::sigma();
                std::array<word_type, 16> initial;
                for (std::size_t i = 0; i < sigma.size(); ++i) {
                    initial[i] = literal<32>(sigma[i]);
                }
                for (std::size_t i = 0; i < 8; ++i) {
                    std::copy_n(key.begin() + 32 * i, 32, initial[4 + i].begin());
                }
                initial[12] = literal<32>(counter);
                std::fill(initial.begin() + 13, initial.end(), literal<32>());

                auto state = initial;
                for (std::size_t round = 0; round < policy::rounds; round += 2) {
                    for (std::size_t i = 0; i < 4; ++i) {
                        quarter_round(state[i], state[4 + i], state[8 + i], state[12 + i]);
                    }
                    for (std::size_t i = 0; i < 4; ++i) {
                        quarter_round(state[i], state[4 + (i + 1) % 4], state[8 + (i + 2) % 4],
                                      state[12 + (i + 3) % 4]);
                    }
                }
                bits<512> block;
                for (std::size_t i = 0; i < state.size(); ++i) {
                    std::ranges::copy(add(state[i], initial[i]), block.begin() + 32 * i);
                }
                return block;
            }

            struct reduction_witness {
                integer_type quotient, remainder, carry1, carry2;
            };

            reduction_witness reduce(const residue_type &acc, const residue_type &block, const residue_type &r) const {
                const integer_type radix = integer_type {1} << 80;
                const integer_type mask = radix - 1;
                const integer_type p = (integer_type {1} << 130) - 5;
                const auto old = integer(acc);
                const auto n = integer(block);
                const auto key = integer(r);
                const auto product = (old + n) * key;
                const auto q = product / p;
                const auto c = product % p;

                // Compute the signed carries from the low and high coefficients. The 80/50-bit
                // limb bounds in the low and middle rows keep both magnitudes below 2^83.
                const auto x0 = (old & mask) + (n & mask);
                const auto x1 = (old >> 80) + (n >> 80);
                const auto carry1 = (x0 * (key & mask) - (q & mask) * (p & mask) - (c & mask)) / radix;
                const auto carry2 = (q >> 80) * (p >> 80) - x1 * (key >> 80);
                const auto bias = integer_type {1} << 83;
                return {q, c, bias + carry1, bias + carry2};
            }

            residue_type poly_step(const residue_type &acc, const residue_type &block, const residue_type &r) {
                // The full multiplication can exceed the field. Use two radix-2^80 limbs
                // and constrain (acc + block) * r = q * (2^130 - 5) + c over the integers.
                reduction_witness hint;
                const auto q = allocate_bits<130>([&] {
                    hint = reduce(acc, block, r);
                    return hint.quotient;
                });
                const auto c = allocate_bits<130>([&] { return hint.remainder; });
                const auto lo = [&](bit_span x) { return ops.pack_le(x.first(80)); };
                const auto hi = [&](bit_span x) { return ops.pack_le(x.last(50)); };
                const auto x0 = lo(acc) + lo(block);
                const auto x1 = hi(acc) + hi(block);
                const auto r0 = lo(r);
                const auto r1 = hi(r);
                const auto z00 = builder.multiply(x0, r0);
                const auto z01 = builder.multiply(x0, r1);
                const auto z10 = builder.multiply(x1, r0);
                const auto z11 = builder.multiply(x1, r1);

                const auto k1 = allocate_bits<84>([&] { return hint.carry1; });
                const auto k2 = allocate_bits<84>([&] { return hint.carry2; });
                const auto radix = value_type {2}.pow(80);
                const auto p0 = radix - value_type {5};
                const auto p1 = value_type {2}.pow(50) - value_type::one();
                const combination_type bias {value_type {2}.pow(83)};
                const auto carry1 = ops.pack_le(k1) - bias;
                const auto carry2 = ops.pack_le(k2) - bias;
                builder.assert_equal(combination_type {z00} - lo(q) * p0 - lo(c), carry1 * radix);
                builder.assert_equal(carry1 + combination_type {z01} + combination_type {z10} - lo(q) * p1 -
                                         hi(q) * p0 - hi(c),
                                     carry2 * radix);
                builder.assert_equal(carry2 + combination_type {z11}, hi(q) * p1);
                return c;
            }

            bits<131> poly1305(const bits<512> &mac_key, const bits<256> &aad, const bits<320> &ciphertext) {
                // Six complete blocks: AAD, ciphertext, eight zero bytes, two little-endian byte counts.
                auto mac = literal<96 * 8>();
                std::ranges::copy(aad, mac.begin());
                std::ranges::copy(ciphertext, mac.begin() + aad.size());
                std::ranges::copy(literal<64>(32), mac.begin() + 80 * 8);
                std::ranges::copy(literal<64>(40), mac.begin() + 88 * 8);

                // Apply the native Poly1305 clamp to a mask, then select the surviving key wires.
                std::array<std::uint8_t, 16> mask;
                mask.fill(0xff);
                crypto3::mac::detail::clamp_poly1305_r(mask);
                auto r = literal<130>();
                for (std::size_t i = 0; i < 128; ++i) {
                    if ((mask[i / 8] >> (i % 8)) & 1) {
                        r[i] = mac_key[i];
                    }
                }

                auto acc = literal<130>();
                for (std::size_t i = 0; i < mac.size(); i += 128) {
                    auto block = literal<130>();
                    std::copy_n(mac.begin() + i, 128, block.begin());
                    block[128] = bit_type::constant(true);
                    acc = poly_step(acc, block, r);
                }

                // Previous residues feed further modular products. The final residue must
                // be canonical before adding s and taking the low 128 bits of the sum.
                const auto slack = allocate_bits<130>([&] { return (integer_type {1} << 130) - 6 - integer(acc); });
                builder.assert_equal(ops.pack_le(acc) + ops.pack_le(slack), value_type {2}.pow(130) - value_type {6});
                return sum<131>(acc, bit_span(mac_key).subspan(128, 128));
            }

            packet_type packet(const bits<256> &key, const bits<256> &aad, const bits<320> &plaintext) {
                const auto mac_key = chacha_block(key, 0);
                const auto stream = chacha_block(key, 1);
                bits<320> ciphertext;
                for (std::size_t i = 0; i < plaintext.size(); ++i) {
                    ciphertext[i] = xor_bits(plaintext[i], stream[i]);
                }
                const auto tag = poly1305(mac_key, aad, ciphertext);
                packet_type result;
                for (std::size_t i = 0; i < result.size() * 8; ++i) {
                    const auto &bit = i < ciphertext.size() ? ciphertext[i] : tag[i - ciphertext.size()];
                    result[i / 8][i % 8] = builder.materialize(bit);
                }
                return result;
            }
        };
    };

}    // namespace nil::blueprint::r1cs::components

#endif    // CRYPTO3_BLUEPRINT_R1CS_COMPONENTS_CHACHA20_POLY1305_HPP
