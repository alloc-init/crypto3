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

#ifndef CRYPTO3_ZK_R1CS_PACKING_HPP
#define CRYPTO3_ZK_R1CS_PACKING_HPP

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <stdexcept>
#include <vector>

#include <nil/crypto3/zk/snark/arithmetization/constraint_satisfaction_problems/r1cs.hpp>

namespace nil::crypto3::zk::snark {

    /**
     * Bind bytes to public limbs and enforce equality of two bounded unsigned sums.
     * The caller supplies all wires, including the remainder. Neither operation allocates
     * intermediate variables. Bits within each byte and each amount are least significant first.
     */
    template<typename FieldType>
    struct r1cs_packing {
        using field_type = FieldType;
        using value_type = typename field_type::value_type;
        using variable_type = math::linear_variable<field_type>;
        using byte_type = std::array<variable_type, 8>;
        using digest_type = std::array<byte_type, 32>;
        using amount_type = std::array<variable_type, 64>;

        enum class bit_checks { enforce, already_boolean };

        /**
         * Pack consecutive big-endian byte groups into public inputs, high limb first.
         * A 32-byte digest produces two 128-bit limbs by default. Input bits may include
         * wire zero (constant one). Use already_boolean only when the circuit already
         * guarantees every input is a bit, for example at the output of a hash gadget.
         */
        template<std::size_t LimbBytes = 16, typename ConstraintSystem, std::size_t Bytes>
        static void generate_packing_constraints(ConstraintSystem &circuit, const std::array<byte_type, Bytes> &bytes,
                                                 const std::array<variable_type, Bytes / LimbBytes> &public_limbs,
                                                 bit_checks checks = bit_checks::enforce) {
            static_assert(LimbBytes > 0 && Bytes > 0 && Bytes % LimbBytes == 0);
            static_assert(LimbBytes <= (field_type::modulus_bits - 1) / 8, "Packed limb may exceed the field modulus");

            const auto count = variable_count(circuit);
            check_wires(public_limbs, 1, circuit.primary_input_size);
            for (const auto &byte : bytes) {
                check_wires(byte, 0, count);
            }

            std::vector<term_type> terms;
            terms.reserve(8 * LimbBytes);
            for (std::size_t i = 0; i < public_limbs.size(); ++i) {
                terms.clear();
                auto weight = value_type::one();
                for (std::size_t j = LimbBytes; j > 0; --j) {
                    append_bits(circuit, bytes[i * LimbBytes + j - 1], terms, weight, checks);
                }
                circuit.add_constraint({combination_type {terms}, variable_type {0}, public_limbs[i]});
            }
        }

        /**
         * Enforce sum(inputs) = sum(outputs) and sum(inputs) + remainder = bound.
         * Supply nonempty lists and exactly bit_width(bound) little-endian remainder bits
         * (none for a zero bound). Every amount and remainder bit must be an allocated
         * variable. The constraints check Booleanity even for wires shared with other gadgets.
         */
        template<typename ConstraintSystem>
        static void generate_balance_constraints(ConstraintSystem &circuit, std::span<const amount_type> inputs,
                                                 std::span<const amount_type> outputs,
                                                 std::span<const variable_type> remainder, std::uint64_t bound) {
            // At most SIZE_MAX amounts plus one remainder, each strictly below 2^64.
            static_assert(field_type::modulus_bits > 64 + std::numeric_limits<std::size_t>::digits,
                          "An unsigned sum may exceed the field modulus");

            if (inputs.empty() || outputs.empty()) {
                throw std::invalid_argument("Missing inputs or outputs for R1CS balance");
            }
            if (remainder.size() != static_cast<std::size_t>(std::bit_width(bound))) {
                throw std::invalid_argument("Incorrect R1CS balance remainder width");
            }
            const auto count = variable_count(circuit);
            for (const auto &amount : inputs) {
                check_wires(amount, 1, count);
            }
            for (const auto &amount : outputs) {
                check_wires(amount, 1, count);
            }
            check_wires(remainder, 1, count);

            const auto add_integer = [&](std::span<const variable_type> bits, std::vector<term_type> &terms) {
                auto weight = value_type::one();
                append_bits(circuit, bits, terms, weight, bit_checks::enforce);
            };
            std::vector<term_type> input_terms, output_terms;
            input_terms.reserve(64 * inputs.size() + remainder.size());
            output_terms.reserve(64 * outputs.size());
            for (const auto &amount : inputs) {
                add_integer(amount, input_terms);
            }
            for (const auto &amount : outputs) {
                add_integer(amount, output_terms);
            }
            const variable_type one {0};
            circuit.add_constraint({combination_type {input_terms}, one, combination_type {output_terms}});
            add_integer(remainder, input_terms);
            circuit.add_constraint({combination_type {input_terms}, one, value_type {bound}});
        }

    private:
        using term_type = math::linear_term<variable_type>;
        using combination_type = math::linear_combination<variable_type>;

        template<typename ConstraintSystem>
        static std::size_t variable_count(const ConstraintSystem &circuit) {
            if (circuit.auxiliary_input_size >= std::numeric_limits<std::size_t>::max() - circuit.primary_input_size) {
                throw std::invalid_argument("Invalid R1CS variable count");
            }
            return circuit.num_variables();
        }

        static void check_wires(std::span<const variable_type> wires, std::size_t first, std::size_t last) {
            for (const auto &wire : wires) {
                if (wire.index < first || wire.index > last) {
                    throw std::invalid_argument("R1CS packing wire outside the allowed range");
                }
            }
        }

        template<typename ConstraintSystem>
        static void append_bits(ConstraintSystem &circuit, std::span<const variable_type> bits,
                                std::vector<term_type> &terms, value_type &weight, bit_checks checks) {
            for (const auto &bit : bits) {
                if (checks != bit_checks::already_boolean) {
                    circuit.add_constraint({bit, bit, bit});
                }
                terms.emplace_back(bit * weight);
                weight += weight;
            }
        }
    };

}    // namespace nil::crypto3::zk::snark

#endif    // CRYPTO3_ZK_R1CS_PACKING_HPP
