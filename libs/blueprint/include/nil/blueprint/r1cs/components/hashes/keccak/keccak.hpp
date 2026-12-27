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

#ifndef CRYPTO3_BLUEPRINT_R1CS_COMPONENTS_KECCAK_HPP
#define CRYPTO3_BLUEPRINT_R1CS_COMPONENTS_KECCAK_HPP

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <vector>

#include <nil/crypto3/detail/static_digest.hpp>
#include <nil/crypto3/hash/detail/keccak/keccak_functions.hpp>
#include <nil/blueprint/r1cs/circuit_builder.hpp>

namespace nil::blueprint::r1cs::components {

    /**
     * FIPS 202 SHA-3 and SHAKE over R1CS byte wires, least significant bit first in each byte.
     * The mode, input wires and output length are fixed at circuit construction. SHA3-256 and
     * SHA3-512 require 32 and 64 output bytes respectively. SHAKE permits any byte length.
     */
    template<typename FieldType>
    class keccak {
    public:
        using field_type = FieldType;
        using value_type = typename field_type::value_type;
        using variable_type = typename circuit_builder<field_type>::variable_type;
        using byte_type = typename circuit_builder<field_type>::byte_type;

        enum class mode { shake128, shake256, sha3_256, sha3_512 };

        /**
         * Absorb and squeeze bytes on a live builder. Input wires must already exist, with wire
         * zero denoting one. Every input bit is constrained to be Boolean. The returned output
         * wires can be used directly in subsequent constraints.
         */
        template<typename ConstraintSystem>
        static std::vector<byte_type> hash(circuit_builder<field_type, ConstraintSystem> &builder, mode function,
                                           std::span<const byte_type> input, std::size_t output_bytes) {
            const auto [rate, suffix] = get_parameters(function, output_bytes);
            // An input in a later block must not alias an intermediate allocated by an earlier block.
            for (const auto &byte : input) {
                for (const auto wire : byte) {
                    builder.validate_bit_input(wire);
                }
            }
            std::vector<byte_type> output(output_bytes);
            sponge<ConstraintSystem> state;
            std::size_t pos = 0;
            for (const auto &byte : input) {
                for (std::size_t i = 0; i < 8; ++i) {
                    const auto bit = builder.bit(byte[i]);
                    auto &target = state.at(pos, i);
                    target = builder.xor_bits(target, bit);
                }
                if (++pos == rate) {
                    state.permute(builder);
                    pos = 0;
                }
            }

            // The suffix contains the first padding bit. The last padding bit always
            // ends the rate block, even when both padding bits are in the same byte.
            for (std::size_t i = 0; i < 8; ++i) {
                if ((suffix >> i) & 1) {
                    state.at(pos, i) = state.at(pos, i).negated();
                }
            }
            state.at(rate - 1, 7) = state.at(rate - 1, 7).negated();

            pos = 0;
            for (auto &byte : output) {
                if (pos == 0) {
                    state.permute(builder);
                }
                for (std::size_t i = 0; i < 8; ++i) {
                    // Keep the state intact for the next squeeze.
                    byte[i] = builder.materialize(state.at(pos, i));
                }
                if (++pos == rate) {
                    pos = 0;
                }
            }
            return output;
        }

        /** Append constraints to an R1CS system or a streaming row consumer. */
        template<typename ConstraintSystem>
        static std::vector<byte_type> generate_constraints(ConstraintSystem &circuit, mode function,
                                                           std::span<const byte_type> input, std::size_t output_bytes) {
            circuit_builder<field_type, ConstraintSystem> builder(circuit);
            return hash(builder, function, input, output_bytes);
        }

        /**
         * Start with assignments for exactly the preceding variables, excluding wire zero.
         * Primary and auxiliary assignments must be disjoint. The input spans must remain
         * valid while the auxiliary vector grows.
         * Append intermediate assignments in constraint order and return the same output wires.
         */
        static std::vector<byte_type> generate_witness(std::span<const value_type> primary,
                                                       crypto3::zk::snark::r1cs_auxiliary_input<field_type> &auxiliary,
                                                       mode function, std::span<const byte_type> input,
                                                       std::size_t output_bytes) {
            circuit_builder<field_type> builder(primary, auxiliary);
            return hash(builder, function, input, output_bytes);
        }

    private:
        struct parameters {
            std::size_t rate;
            std::uint8_t suffix;
        };

        static parameters get_parameters(mode function, std::size_t output_bytes) {
            using crypto3::hashes::detail::keccak_1600_policy;
            switch (function) {
                case mode::shake128:
                    return {keccak_1600_policy<128>::block_bits / 8, 0x1f};
                case mode::shake256:
                    return {keccak_1600_policy<256>::block_bits / 8, 0x1f};
                case mode::sha3_256:
                    if (output_bytes == 32) {
                        return {keccak_1600_policy<256>::block_bits / 8, 0x06};
                    }
                    break;
                case mode::sha3_512:
                    if (output_bytes == 64) {
                        return {keccak_1600_policy<512>::block_bits / 8, 0x06};
                    }
                    break;
            }
            throw std::invalid_argument("Invalid Keccak mode or digest length");
        }

        template<typename ConstraintSystem>
        struct sponge {
            using builder_type = circuit_builder<field_type, ConstraintSystem>;
            using bit_type = typename builder_type::bit_type;
            using lane_type = std::array<bit_type, 64>;
            using state_type = std::array<lane_type, 25>;

            state_type lanes {};

            bit_type &at(std::size_t byte, std::size_t index) {
                return lanes[byte / 8][8 * (byte % 8) + index];
            }

            void permute(builder_type &builder) {
                // Keccak-f[1600] uses lane x + 5*y, with bit position z inside the lane.
                static constexpr std::array<unsigned, 25> rotations {0,  1,  62, 28, 27, 36, 44, 6,  55, 20, 3,  10, 43,
                                                                     25, 39, 41, 45, 15, 21, 8,  18, 2,  61, 56, 14};
                for (std::uint64_t rc : crypto3::hashes::detail::keccak_1600_functions<128>::round_constants) {
                    std::array<lane_type, 5> parity {};
                    for (std::size_t x = 0; x < 5; ++x) {
                        for (std::size_t y = 0; y < 5; ++y) {
                            for (std::size_t z = 0; z < 64; ++z) {
                                parity[x][z] = builder.xor_bits(parity[x][z], lanes[x + 5 * y][z]);
                            }
                        }
                    }

                    // Theta followed by rho and pi. Rotations and lane moves only rewire bits.
                    state_type rotated;
                    for (std::size_t x = 0; x < 5; ++x) {
                        for (std::size_t z = 0; z < 64; ++z) {
                            const auto theta =
                                builder.xor_bits(parity[(x + 4) % 5][z], parity[(x + 1) % 5][(z + 63) % 64]);
                            for (std::size_t y = 0; y < 5; ++y) {
                                const std::size_t lane = x + 5 * y;
                                rotated[y + 5 * ((2 * x + 3 * y) % 5)][(z + rotations[lane]) % 64] =
                                    builder.xor_bits(lanes[lane][z], theta);
                            }
                        }
                    }

                    // Chi and iota.
                    for (std::size_t y = 0; y < 5; ++y) {
                        for (std::size_t x = 0; x < 5; ++x) {
                            for (std::size_t z = 0; z < 64; ++z) {
                                const auto nonlinear = builder.and_bits(rotated[(x + 1) % 5 + 5 * y][z].negated(),
                                                                        rotated[(x + 2) % 5 + 5 * y][z]);
                                lanes[x + 5 * y][z] = builder.xor_bits(rotated[x + 5 * y][z], nonlinear);
                            }
                        }
                    }
                    for (std::size_t z = 0; z < 64; ++z) {
                        if ((rc >> z) & 1) {
                            lanes[0][z] = lanes[0][z].negated();
                        }
                    }
                }
            }
        };
    };

}    // namespace nil::blueprint::r1cs::components

#endif    // CRYPTO3_BLUEPRINT_R1CS_COMPONENTS_KECCAK_HPP
