//---------------------------------------------------------------------------//
// Copyright (c) 2026 Alloc Init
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

#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <limits>
#include <stdexcept>
#include <utility>
#include <vector>

#include <boost/multiprecision/cpp_int.hpp>

#include <nil/crypto3/algebra/fields/alt_bn128/base_field.hpp>
#include <nil/crypto3/algebra/fields/alt_bn128/scalar_field.hpp>
#include <nil/crypto3/algebra/fields/field_order.hpp>
#include <nil/crypto3/zk/snark/arithmetization/constraint_satisfaction_problems/bqs.hpp>

namespace nil::crypto3::zk::snark::reductions {

    /** Bounded base-field arithmetic in Boolean rows over the BN254 scalar field. */
    template<typename BaseField = algebra::fields::alt_bn128_base_field<254>, std::size_t LimbBits = 64>
    struct groth16_bqs_fp {
        using scalar_field_type = algebra::fields::alt_bn128_scalar_field<254>;
        using system_type = bqs_constraint_system<scalar_field_type>;
        using scalar_type = typename system_type::field_value_type;
        using witness_type = std::vector<scalar_type>;
        using integer_type = boost::multiprecision::cpp_int;

        static constexpr std::size_t word_bits = boost::multiprecision::msb(BaseField::modulus) + 1;
        static_assert(LimbBits > 0 && LimbBits <= 64);
        static_assert(LimbBits + 2 < scalar_field_type::modulus_bits);
        static constexpr std::size_t limb_count = (word_bits + LimbBits - 1) / LimbBits;

        // Slots are contiguous and least-significant bit first. An empty range represents zero.
        struct bit_range {
            std::size_t first = 0;
            std::size_t size = 0;

            // Reconstruct the unsigned integer, requiring each slot to contain zero or one.
            integer_type read(const witness_type &witness) const {
                check_extent(witness);
                integer_type result = 0;
                for (std::size_t i = 0; i < size; ++i) {
                    const auto &bit = witness[first + i];
                    if (bit.is_one()) {
                        boost::multiprecision::bit_set(result, i);
                    } else if (!bit.is_zero()) {
                        throw std::invalid_argument("BQS witness slot is not Boolean");
                    }
                }
                return result;
            }

            // Write value least-significant bit first, requiring 0 <= value < 2^size.
            void write(witness_type &witness, const integer_type &value) const {
                check_extent(witness);
                if (value < 0 || (value >> size) != 0) {
                    throw std::invalid_argument("integer does not fit BQS witness range");
                }
                for (std::size_t i = 0; i < size; ++i) {
                    witness[first + i] =
                        boost::multiprecision::bit_test(value, i) ? scalar_type::one() : scalar_type::zero();
                }
            }

            // Compare layout positions by their starting slot and width.
            bool operator==(const bit_range &) const = default;

            // Require the range to fit inside the witness and reserve slot zero for the constant one.
            void check_extent(const witness_type &witness) const {
                if ((first == 0 && size != 0) || first > witness.size() || size > witness.size() - first) {
                    throw std::out_of_range("BQS bit range outside witness");
                }
            }
        };

        // Exact addition ends in zero. Modular addition ends in the one-bit quotient.
        struct carry_chain {
            bit_range quotient, interior;

            // Select the outgoing carry for this column, using the quotient range after the top limb.
            bit_range after(std::size_t column) const {
                if (column + 1 == limb_count) {
                    return quotient;
                }
                const auto width = 1 + quotient.size;
                return {interior.first + column * width, width};
            }
        };

        struct canonical_word {
            // bits <- x
            // slack <- (p-1) - x
            bit_range bits, slack;
            carry_chain carries;
        };

        enum class operation { addition, subtraction };
        struct linear_operation {
            operation kind;
            bit_range left, right;
            canonical_word result;
            carry_chain carries;
        };

        // Reserve input words first when their coordinates must form a contiguous witness prefix.
        static bit_range reserve_word(system_type &system) {
            return reserve_bits(system, word_bits);
        }

        // Initialize w[0] to one and all allocated unknown bits to zero.
        static witness_type make_witness(const system_type &system) {
            if (system.unknowns == std::numeric_limits<std::size_t>::max()) {
                throw std::length_error("BQS witness dimension overflow");
            }
            witness_type witness(system.unknowns + 1, scalar_type::zero());
            witness[0] = scalar_type::one();
            return witness;
        }

        // x + slack = p - 1 as a bounded integer sum, with zero incoming and final carry.
        static canonical_word constrain(system_type &system, bit_range bits) {
            if (bits.size != word_bits || bits.first == 0 || bits.first > system.unknowns ||
                bits.size - 1 > system.unknowns - bits.first) {
                throw std::invalid_argument("expected a reserved base-field word");
            }
            system_type rows {system.unknowns, {}};
            const auto word = constrain_word(rows, bits);
            append(system, rows);
            return word;
        }

        // Constrain the canonical sum modulo p. Both operands must already be constrained in this system.
        static linear_operation add(system_type &system, const canonical_word &a, const canonical_word &b) {
            return constrain_operation(system, operation::addition, a.bits, b.bits);
        }

        // Constrain a - b modulo p. The quotient bit records whether a borrow was needed.
        static linear_operation subtract(system_type &system, const canonical_word &a, const canonical_word &b) {
            return constrain_operation(system, operation::subtraction, a.bits, b.bits);
        }

        // Constrain -a modulo p using zero as the left operand of subtraction.
        static linear_operation negate(system_type &system, const canonical_word &a) {
            return constrain_operation(system, operation::subtraction, {}, a.bits);
        }

        // Fill the value bits, the slack p - 1 - value, and the range-check carries.
        static void assign(witness_type &witness, const canonical_word &word, const integer_type &value) {
            if (value < 0 || value >= modulus()) {
                throw std::invalid_argument("noncanonical base-field integer");
            }
            word.carries.interior.check_extent(witness);
            const integer_type slack = range_bound() - value;
            word.bits.write(witness, value);
            word.slack.write(witness, slack);
            assign_carries(witness, word.carries, value, slack, false);
        }

        // Read the operands and fill the canonical result, reduction bit, and carries.
        static void assign(witness_type &witness, const linear_operation &op) {
            const integer_type left = op.left.read(witness);
            const integer_type right = op.right.read(witness);
            if (left >= modulus() || right >= modulus()) {
                throw std::invalid_argument("noncanonical base-field operand");
            }
            op.carries.interior.check_extent(witness);
            const bool subtracting = op.kind == operation::subtraction;
            integer_type result = left;
            if (subtracting) {
                result -= right;
            } else {
                result += right;
            }
            const bool reduce = result < 0 || result >= modulus();
            if (reduce) {
                result += subtracting ? modulus() : -modulus();
            }
            assign(witness, op.result, result);
            assign_carries(witness, op.carries, subtracting ? result : left, right, reduce);
        }

    private:
        using form_type = typename system_type::linear_combination_type;
        using variable_type = typename form_type::variable_type;

        // Return the base-field modulus p as an integer for limb arithmetic.
        static const integer_type &modulus() {
            static const integer_type value = algebra::fields::field_characteristic<BaseField>();
            return value;
        }

        // When a sum needs reduction, adding 2^word_bits - p subtracts p from its low word.
        static const integer_type &complement() {
            static const integer_type value = (integer_type(1) << word_bits) - modulus();
            return value;
        }

        // Allocate consecutive unknown slots while keeping room for w[0] in the witness length.
        static bit_range reserve_bits(system_type &system, std::size_t count) {
            if (system.unknowns >= std::numeric_limits<std::size_t>::max() - count) {
                throw std::length_error("BQS witness dimension overflow");
            }
            const bit_range range {system.unknowns + 1, count};
            system.unknowns += count;
            return range;
        }

        // Each interior carry uses one bit for an exact sum or two for a modular sum with a quotient bit.
        static carry_chain reserve_carries(system_type &system, bool modular) {
            const std::size_t quotient_bits = modular ? 1 : 0;
            const auto interior_bits = (limb_count - 1) * (1 + quotient_bits);
            const auto slots = reserve_bits(system, quotient_bits + interior_bits);
            return {{slots.first, quotient_bits}, {slots.first + quotient_bits, interior_bits}};
        }

        // Limit the top limb to the bits remaining in the word.
        static std::size_t limb_width(std::size_t column) {
            return std::min(LimbBits, word_bits - column * LimbBits);
        }

        // Extract the integer limb at this column, counting from the least-significant limb.
        static std::uint64_t digit(const integer_type &value, std::size_t column) {
            const auto width = limb_width(column);
            return static_cast<std::uint64_t>((value >> (column * LimbBits)) & ((integer_type(1) << width) - 1));
        }

        // Build the linear form with coefficient 2^i on witness slot first + i.
        static form_type packed(bit_range bits) {
            form_type form;
            form.terms.reserve(bits.size);
            auto weight = scalar_type::one();
            for (std::size_t i = 0; i < bits.size; ++i) {
                form.add_term(variable_type(bits.first + i), weight);
                weight = weight.doubled();
            }
            return form;
        }

        // Build the linear form for one limb. An empty word supplies the constant zero.
        static form_type limb(bit_range word, std::size_t column) {
            return word.size == 0 ? form_type() : packed({word.first + column * LimbBits, limb_width(column)});
        }

        // With K = 2^word_bits - p, emit a + b + q*K = total + q*2^word_bits.
        // For a range check the total is the public constant p - 1 and q is zero.
        // Each digit equation is exact in Fr: even for arbitrary encoded carries (0..3),
        // each side is less than 4 * 2^LimbBits <= 2^66 < r. The top limb uses its own radix.
        static void emit_sum(system_type &system, bit_range a, bit_range b, bit_range total, const carry_chain &chain) {
            const bool modular = chain.quotient.size != 0;
            const integer_type &public_value = modular ? complement() : range_bound();
            form_type incoming;
            for (std::size_t i = 0; i < limb_count; ++i) {
                auto outgoing = packed(chain.after(i));
                const scalar_type radix(scalar_field_type::integral_type(1) << limb_width(i));
                auto left = limb(a, i) + limb(b, i) + incoming;
                auto right = limb(total, i) + outgoing * radix;
                if (const auto d = digit(public_value, i); d != 0) {
                    if (modular) {
                        left = left + form_type(variable_type(chain.quotient.first) * scalar_type(d));
                    } else {
                        right = form_type(scalar_type(d)) + right;
                    }
                }
                auto &row = system.constraints.emplace_back();
                row.products.emplace_back(std::move(left), variable_type(0));
                row.c = std::move(right);
                incoming = std::move(outgoing);
            }
        }

        // Return p - 1, the largest canonical base-field integer.
        static const integer_type &range_bound() {
            static const integer_type bound = modulus() - 1;
            return bound;
        }

        // Allocate the slack and carries, then emit one range-check row per limb.
        static canonical_word constrain_word(system_type &rows, bit_range bits) {
            const canonical_word word {bits, reserve_word(rows), reserve_carries(rows, false)};
            emit_sum(rows, bits, word.slack, {}, word.carries);
            return word;
        }

        // Move the completed rows into the system and adopt their final count of witness bits.
        static void append(system_type &system, system_type &rows) {
            system.constraints.insert(system.constraints.end(), std::make_move_iterator(rows.constraints.begin()),
                                      std::make_move_iterator(rows.constraints.end()));
            system.unknowns = rows.unknowns;
        }

        // Allocate a canonical result and express the requested operation as a modular sum.
        static linear_operation constrain_operation(system_type &system, operation kind, bit_range left,
                                                    bit_range right) {
            system_type rows {system.unknowns, {}};
            const auto result = constrain_word(rows, reserve_word(rows));
            const auto chain = reserve_carries(rows, true);
            const bool subtracting = kind == operation::subtraction;
            // Subtraction enforces result + right = left + q*p. Negation fixes left to zero.
            emit_sum(rows, subtracting ? result.bits : left, right, subtracting ? left : result.bits, chain);
            append(system, rows);
            return {kind, left, right, result, chain};
        }

        // Write each carry from a + b, including the modulus complement when reduction is needed.
        static void assign_carries(witness_type &witness, const carry_chain &chain, const integer_type &a,
                                   const integer_type &b, bool reduce) {
            chain.quotient.write(witness, integer_type(reduce));
            integer_type carry = 0;
            for (std::size_t i = 0; i + 1 < limb_count; ++i) {
                carry += digit(a, i);
                carry += digit(b, i);
                if (reduce) {
                    carry += digit(complement(), i);
                }
                carry >>= limb_width(i);
                chain.after(i).write(witness, carry);
            }
        }
    };

}    // namespace nil::crypto3::zk::snark::reductions
