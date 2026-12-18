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

#ifndef CRYPTO3_ZK_R1CS_KECCAK_HPP
#define CRYPTO3_ZK_R1CS_KECCAK_HPP

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <limits>
#include <span>
#include <stdexcept>
#include <vector>

#include <nil/crypto3/detail/static_digest.hpp>
#include <nil/crypto3/hash/detail/keccak/keccak_functions.hpp>
#include <nil/crypto3/zk/snark/arithmetization/constraint_satisfaction_problems/r1cs.hpp>

namespace nil::crypto3::zk::snark {

    /**
     * FIPS 202 SHA-3 and SHAKE over R1CS byte wires, least significant bit first in each byte.
     * The mode, input wires and output length are fixed at circuit construction. SHA3-256 and
     * SHA3-512 require 32 and 64 output bytes respectively. SHAKE permits any byte length.
     */
    template<typename FieldType>
    class r1cs_keccak {
    public:
        using field_type = FieldType;
        using value_type = typename field_type::value_type;
        using variable_type = math::linear_variable<field_type>;
        using byte_type = std::array<variable_type, 8>;

        enum class mode { shake128, shake256, sha3_256, sha3_512 };

        /**
         * Append constraints to an R1CS system or a streaming row consumer. Input wires must
         * already exist, with wire zero denoting one. Every input bit is constrained to be Boolean.
         * The returned output wires can be used directly in subsequent constraints.
         */
        template<typename ConstraintSystem>
        static std::vector<byte_type> generate_constraints(ConstraintSystem &circuit, mode function,
                                                           std::span<const byte_type> input, std::size_t output_bytes) {
            return sponge<ConstraintSystem> {circuit}.hash(function, input, output_bytes);
        }

        /**
         * Start with assignments for exactly the preceding variables, excluding wire zero.
         * Primary and auxiliary assignments must be disjoint. The input spans must remain
         * valid while the auxiliary vector grows.
         * Append intermediate assignments in constraint order and return the same output wires.
         */
        static std::vector<byte_type> generate_witness(std::span<const value_type> primary,
                                                       r1cs_auxiliary_input<field_type> &auxiliary, mode function,
                                                       std::span<const byte_type> input, std::size_t output_bytes) {
            const auto less = std::less<> {};
            if (!primary.empty() && !auxiliary.empty() && less(primary.data(), auxiliary.data() + auxiliary.size()) &&
                less(auxiliary.data(), primary.data() + primary.size())) {
                throw std::invalid_argument("Overlapping R1CS assignments");
            }
            return sponge<r1cs_constraint_system<field_type>> {primary, auxiliary}.hash(function, input, output_bytes);
        }

    private:
        using combination_type = math::linear_combination<variable_type>;

        // Carry complements without additional gates. The initial state is the complement of wire zero.
        struct bit {
            variable_type wire {0};
            bool complemented = true;

            bool is_constant() const {
                return wire.index == 0;
            }

            bit negated() const {
                return {wire, !complemented};
            }

            combination_type expression() const {
                return complemented ? combination_type {variable_type {0}} - combination_type {wire} :
                                      combination_type {wire};
            }
        };

        using lane_type = std::array<bit, 64>;
        using state_type = std::array<lane_type, 25>;

        struct parameters {
            std::size_t rate;
            std::uint8_t suffix;
        };

        static parameters get_parameters(mode function, std::size_t output_bytes) {
            using hashes::detail::keccak_1600_policy;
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

        // Both passes share the gate sequence. Only wire identities and known constants
        // may affect allocation, never the values of the private assignment.
        template<typename ConstraintSystem>
        class sponge {
            ConstraintSystem *circuit_ = nullptr;
            std::span<const value_type> primary_;
            r1cs_auxiliary_input<field_type> *auxiliary_ = nullptr;
            std::size_t variables_;
            state_type state_ {};

            static std::size_t variable_count(std::size_t primary, std::size_t auxiliary) {
                // R1CS also reserves one index for the implicit constant.
                if (auxiliary >= std::numeric_limits<std::size_t>::max() - primary) {
                    throw std::length_error("Too many R1CS variables");
                }
                return primary + auxiliary;
            }

            const value_type &value(variable_type wire) const {
                return wire.index <= primary_.size() ? primary_[wire.index - 1] :
                                                       (*auxiliary_)[wire.index - primary_.size() - 1];
            }

            bool read(bit input) const {
                return (input.is_constant() || value(input.wire) == value_type::one()) != input.complemented;
            }

            void check_input(std::span<const byte_type> input) const {
                for (const auto &byte : input) {
                    for (const auto wire : byte) {
                        if (wire.index > variables_) {
                            throw std::invalid_argument("Unallocated Keccak input wire");
                        }
                        if (auxiliary_ && wire.index != 0) {
                            const auto &v = value(wire);
                            if (v != value_type::zero() && v != value_type::one()) {
                                throw std::invalid_argument("Non-Boolean Keccak input");
                            }
                        }
                    }
                }
            }

            bit allocate(bool assignment) {
                if (variables_ == std::numeric_limits<std::size_t>::max() - 1) {
                    throw std::length_error("Too many R1CS variables");
                }
                if (circuit_) {
                    ++circuit_->auxiliary_input_size;
                } else {
                    auxiliary_->emplace_back(assignment ? value_type::one() : value_type::zero());
                }
                return {variable_type {++variables_}, false};
            }

            bit xor_bits(bit a, bit b) {
                if (a.is_constant()) {
                    return a.complemented ? b : b.negated();
                }
                if (b.is_constant()) {
                    return b.complemented ? a : a.negated();
                }
                if (a.wire == b.wire) {
                    return {variable_type {0}, a.complemented == b.complemented};
                }

                // 2xy = x + y - z enforces XOR on the underlying Boolean wires.
                bit result = allocate(auxiliary_ && value(a.wire) != value(b.wire));
                if (circuit_) {
                    circuit_->add_constraint(
                        {a.wire * value_type {2}, b.wire,
                         combination_type {a.wire} + combination_type {b.wire} - combination_type {result.wire}});
                }
                result.complemented = a.complemented != b.complemented;
                return result;
            }

            bit and_bits(bit a, bit b) {
                if (a.is_constant()) {
                    return a.complemented ? bit {} : b;
                }
                if (b.is_constant()) {
                    return b.complemented ? bit {} : a;
                }
                if (a.wire == b.wire) {
                    return a.complemented == b.complemented ? a : bit {};
                }

                const bit result = allocate(auxiliary_ && read(a) && read(b));
                if (circuit_) {
                    circuit_->add_constraint({a.expression(), b.expression(), result.wire});
                }
                return result;
            }

            void permute() {
                // Keccak-f[1600] uses lane x + 5*y, with bit position z inside the lane.
                static constexpr std::array<unsigned, 25> rotations {0,  1,  62, 28, 27, 36, 44, 6,  55, 20, 3,  10, 43,
                                                                     25, 39, 41, 45, 15, 21, 8,  18, 2,  61, 56, 14};
                for (std::uint64_t rc : hashes::detail::keccak_1600_functions<128>::round_constants) {
                    std::array<lane_type, 5> parity {};
                    for (std::size_t x = 0; x < 5; ++x) {
                        for (std::size_t y = 0; y < 5; ++y) {
                            for (std::size_t z = 0; z < 64; ++z) {
                                parity[x][z] = xor_bits(parity[x][z], state_[x + 5 * y][z]);
                            }
                        }
                    }

                    // Theta followed by rho and pi. Rotations and lane moves only rewire bits.
                    state_type rotated;
                    for (std::size_t x = 0; x < 5; ++x) {
                        for (std::size_t z = 0; z < 64; ++z) {
                            const bit theta = xor_bits(parity[(x + 4) % 5][z], parity[(x + 1) % 5][(z + 63) % 64]);
                            for (std::size_t y = 0; y < 5; ++y) {
                                const std::size_t lane = x + 5 * y;
                                rotated[y + 5 * ((2 * x + 3 * y) % 5)][(z + rotations[lane]) % 64] =
                                    xor_bits(state_[lane][z], theta);
                            }
                        }
                    }

                    // Chi and iota.
                    for (std::size_t y = 0; y < 5; ++y) {
                        for (std::size_t x = 0; x < 5; ++x) {
                            for (std::size_t z = 0; z < 64; ++z) {
                                const bit nonlinear = and_bits(rotated[(x + 1) % 5 + 5 * y][z].negated(),
                                                               rotated[(x + 2) % 5 + 5 * y][z]);
                                state_[x + 5 * y][z] = xor_bits(rotated[x + 5 * y][z], nonlinear);
                            }
                        }
                    }
                    for (std::size_t z = 0; z < 64; ++z) {
                        if ((rc >> z) & 1) {
                            state_[0][z] = state_[0][z].negated();
                        }
                    }
                }
            }

            bit &at(std::size_t byte, std::size_t index) {
                return state_[byte / 8][8 * (byte % 8) + index];
            }

        public:
            explicit sponge(ConstraintSystem &circuit) :
                circuit_(&circuit),
                variables_(variable_count(circuit.primary_input_size, circuit.auxiliary_input_size)) {
            }

            sponge(std::span<const value_type> primary, r1cs_auxiliary_input<field_type> &auxiliary) :
                primary_(primary), auxiliary_(&auxiliary),
                variables_(variable_count(primary.size(), auxiliary.size())) {
            }

            std::vector<byte_type> hash(mode function, std::span<const byte_type> input, std::size_t output_bytes) {
                const auto [rate, suffix] = get_parameters(function, output_bytes);
                check_input(input);
                std::vector<byte_type> output(output_bytes);

                std::size_t pos = 0;
                for (const auto &byte : input) {
                    for (std::size_t i = 0; i < 8; ++i) {
                        const auto wire = byte[i];
                        if (circuit_) {
                            circuit_->add_constraint({wire, wire, wire});
                        }
                        at(pos, i) = xor_bits(at(pos, i), {wire, false});
                    }
                    if (++pos == rate) {
                        permute();
                        pos = 0;
                    }
                }

                // The suffix contains the first padding bit. The last padding bit always
                // ends the rate block, even when both padding bits are in the same byte.
                for (std::size_t i = 0; i < 8; ++i) {
                    if ((suffix >> i) & 1) {
                        at(pos, i) = at(pos, i).negated();
                    }
                }
                at(rate - 1, 7) = at(rate - 1, 7).negated();

                pos = 0;
                for (auto &byte : output) {
                    if (pos == 0) {
                        permute();
                    }
                    for (std::size_t i = 0; i < 8; ++i) {
                        bit result = at(pos, i);
                        if (result.complemented) {
                            // Expose a positive wire without changing the state for the next squeeze.
                            const bit out = allocate(auxiliary_ && read(result));
                            if (circuit_) {
                                circuit_->add_constraint({result.expression(), variable_type {0}, out.wire});
                            }
                            result = out;
                        }
                        byte[i] = result.wire;
                    }
                    if (++pos == rate) {
                        pos = 0;
                    }
                }
                return output;
            }
        };
    };

}    // namespace nil::crypto3::zk::snark

#endif    // CRYPTO3_ZK_R1CS_KECCAK_HPP
