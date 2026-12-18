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

#ifndef CRYPTO3_BLUEPRINT_R1CS_COMPONENTS_PACKING_HPP
#define CRYPTO3_BLUEPRINT_R1CS_COMPONENTS_PACKING_HPP

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <stdexcept>
#include <vector>

#include <nil/blueprint/r1cs/arithmetic.hpp>

namespace nil::blueprint::r1cs::components {

    /**
     * Bind bytes to field limbs and enforce equality of two bounded unsigned sums.
     * The caller supplies all wires, including the remainder. Neither operation allocates
     * intermediate variables. Bits within each byte and each amount are least significant first.
     */
    template<typename FieldType>
    struct packing {
        using field_type = FieldType;
        using value_type = typename field_type::value_type;
        using variable_type = typename circuit_builder<field_type>::variable_type;
        using byte_type = typename circuit_builder<field_type>::byte_type;
        using digest_type = std::array<byte_type, 32>;
        using amount_type = std::array<variable_type, 64>;

        enum class bit_checks { enforce, already_boolean };

        /**
         * Bind consecutive big-endian byte groups to allocated nonconstant limbs, high limb first.
         * The caller controls visibility. Allocate public limbs with builder.allocate_public().
         * A 32-byte digest produces two 128-bit limbs by default. Input bits may include
         * wire zero (constant one). Use already_boolean only when the circuit already
         * guarantees every input is a bit, for example at the output of a hash gadget.
         * Both modes reject non-Boolean input values in the witness pass.
         */
        template<std::size_t LimbBytes = 16, typename ConstraintSystem, std::size_t Bytes>
        static void bind_limbs(circuit_builder<field_type, ConstraintSystem> &builder,
                               const std::array<byte_type, Bytes> &bytes,
                               const std::array<variable_type, Bytes / LimbBytes> &limbs,
                               bit_checks checks = bit_checks::enforce) {
            static_assert(LimbBytes > 0 && Bytes > 0 && Bytes % LimbBytes == 0);
            static_assert(LimbBytes <= (arithmetic<field_type, ConstraintSystem>::field_bits - 1) / 8,
                          "Packed limb may exceed the field modulus");

            check_allocated(limbs, builder.num_variables());
            for (const auto &byte : bytes) {
                for (const auto &wire : byte) {
                    builder.validate_bit_input(wire);
                }
            }

            for (std::size_t i = 0; i < limbs.size(); ++i) {
                // Reverse the byte order within each limb. Bits within each byte are already little-endian.
                std::array<variable_type, 8 * LimbBytes> bits;
                for (std::size_t j = 0; j < LimbBytes; ++j) {
                    const auto &byte = bytes[(i + 1) * LimbBytes - j - 1];
                    std::copy(byte.begin(), byte.end(), bits.begin() + 8 * j);
                }
                const auto packed =
                    checks == bit_checks::already_boolean ? pack_prechecked(bits) : pack_checked(builder, bits);
                builder.assert_equal(packed, limbs[i], "limb");
            }
        }

        /** Bind each limb to an existing public input. Reject auxiliary output wires. */
        template<std::size_t LimbBytes = 16, typename ConstraintSystem, std::size_t Bytes>
        static void generate_packing_constraints(ConstraintSystem &circuit, const std::array<byte_type, Bytes> &bytes,
                                                 const std::array<variable_type, Bytes / LimbBytes> &public_limbs,
                                                 bit_checks checks = bit_checks::enforce) {
            check_allocated(public_limbs, circuit.primary_input_size);
            auto builder = constraint_builder(circuit);
            bind_limbs<LimbBytes>(builder, bytes, public_limbs, checks);
        }

        /**
         * Enforce sum(inputs) = sum(outputs) and sum(inputs) + remainder = bound.
         * Supply nonempty lists and exactly bit_width(bound) little-endian remainder bits
         * (none for a zero bound). Every amount and remainder bit must be an allocated
         * variable. The constraints check Booleanity even for wires shared with other gadgets.
         */
        template<typename ConstraintSystem>
        static void assert_balance(circuit_builder<field_type, ConstraintSystem> &builder,
                                   std::span<const amount_type> inputs, std::span<const amount_type> outputs,
                                   std::span<const variable_type> remainder, std::uint64_t bound) {
            // At most SIZE_MAX amounts plus one remainder, each strictly below 2^64.
            static_assert(arithmetic<field_type, ConstraintSystem>::field_bits >
                              64 + std::numeric_limits<std::size_t>::digits,
                          "An unsigned sum may exceed the field modulus");

            if (inputs.empty() || outputs.empty()) {
                throw std::invalid_argument("Missing inputs or outputs for R1CS balance");
            }
            if (remainder.size() != static_cast<std::size_t>(std::bit_width(bound))) {
                throw std::invalid_argument("Incorrect R1CS balance remainder width");
            }
            const auto count = builder.num_variables();
            for (const auto &amount : inputs) {
                check_allocated(amount, count);
            }
            for (const auto &amount : outputs) {
                check_allocated(amount, count);
            }
            check_allocated(remainder, count);

            const auto sum = [&](std::span<const amount_type> amounts) {
                // Merge shared wires once across all amounts, without repeatedly copying the running sum.
                std::vector<term_type> terms;
                terms.reserve(64 * amounts.size());
                for (const auto &amount : amounts) {
                    const auto packed = pack_checked(builder, amount);
                    terms.insert(terms.end(), packed.begin(), packed.end());
                }
                return combination_type {terms};
            };
            auto input_sum = sum(inputs);
            const auto output_sum = sum(outputs);
            builder.assert_equal(input_sum, output_sum, "balance");
            if (!remainder.empty()) {
                input_sum = input_sum + pack_checked(builder, remainder);
            }
            builder.assert_equal(input_sum, value_type {bound}, "bound");
        }

        /** Emit the same bounded sum constraints on an existing system. */
        template<typename ConstraintSystem>
        static void generate_balance_constraints(ConstraintSystem &circuit, std::span<const amount_type> inputs,
                                                 std::span<const amount_type> outputs,
                                                 std::span<const variable_type> remainder, std::uint64_t bound) {
            auto builder = constraint_builder(circuit);
            assert_balance(builder, inputs, outputs, remainder, bound);
        }

    private:
        using term_type = crypto3::math::linear_term<variable_type>;
        using combination_type = typename circuit_builder<field_type>::combination_type;

        template<typename ConstraintSystem>
        static auto constraint_builder(ConstraintSystem &circuit) {
            try {
                return circuit_builder<field_type, ConstraintSystem> {circuit};
            } catch (const std::length_error &) {
                // Preserve the constraint-only API's exception for invalid input dimensions.
                throw std::invalid_argument("Invalid R1CS variable count");
            }
        }

        template<typename Builder>
        static combination_type pack_checked(Builder &builder, std::span<const variable_type> wires) {
            std::vector<typename Builder::bit_type> bits;
            bits.reserve(wires.size());
            for (const auto &wire : wires) {
                bits.push_back(builder.bit(wire, "bit"));
            }
            return arithmetic(builder).pack_le(bits);
        }

        static void check_allocated(std::span<const variable_type> wires, std::size_t last) {
            for (const auto &wire : wires) {
                if (wire.index == 0 || wire.index > last) {
                    throw std::invalid_argument("R1CS packing wire outside the allowed range");
                }
            }
        }

        // A hash gadget can supply already-constrained raw wires. Avoid rechecking them
        // in the circuit or turning them into trusted builder bits.
        static combination_type pack_prechecked(std::span<const variable_type> bits) {
            std::vector<term_type> terms;
            terms.reserve(bits.size());
            auto weight = value_type::one();
            for (const auto &bit : bits) {
                terms.emplace_back(bit * weight);
                weight += weight;
            }
            return combination_type {terms};
        }
    };

}    // namespace nil::blueprint::r1cs::components

#endif    // CRYPTO3_BLUEPRINT_R1CS_COMPONENTS_PACKING_HPP
