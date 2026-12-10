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

#pragma once

#include <algorithm>
#include <array>
#include <bit>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>
#include <utility>
#include <vector>

#include <boost/multiprecision/cpp_int.hpp>
#include <boost/multiprecision/integer.hpp>

#include <nil/crypto3/algebra/fields/alt_bn128/base_field.hpp>
#include <nil/crypto3/algebra/fields/alt_bn128/scalar_field.hpp>
#include <nil/crypto3/algebra/fields/field_order.hpp>
#include <nil/crypto3/math/linear_combination.hpp>
#include <nil/crypto3/multiprecision/inverse.hpp>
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
        static constexpr std::size_t product_limit = 2047;
        static_assert(LimbBits > 0 && LimbBits <= 64);
        static_assert(LimbBits + 2 < scalar_field_type::modulus_bits);
        static constexpr std::size_t limb_count = (word_bits + LimbBits - 1) / LimbBits;
        static constexpr std::size_t product_carry_bits = LimbBits + std::bit_width(limb_count) + 1;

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
            auto operator<=>(const bit_range &) const = default;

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
            // Ordinary words carry slack = (p-1) - x. A word pinned to public bits needs no range witness.
            bit_range bits, slack;
            carry_chain carries;

            // Require every allocated part of the word to fit in the witness.
            void check_extent(const witness_type &witness) const {
                bits.check_extent(witness);
                slack.check_extent(witness);
                carries.interior.check_extent(witness);
            }
        };

        enum class operation { addition, subtraction };

        struct linear_operation {
            operation kind;
            bit_range left, right;
            canonical_word result;
            carry_chain carries;
        };

        struct product_operation {
            bit_range left;
            // With a second input, result is the remainder. For an inverse, result is the second factor.
            std::optional<bit_range> right;
            canonical_word result;
            bit_range quotient;
            // Only interior signed carries are stored, biased by 2^(product_carry_bits-1).
            // The first incoming carry and the last outgoing carry are both the public zero.
            std::array<bit_range, 2 * (limb_count - 1)> carries;
        };

        // coefficient * left * right. Here {0,1} is the constant-one slot, so {c,x} is c*x and {c} is c.
        // Put a common factor on the left to share its limbs across products and equations.
        struct modular_term {
            integer_type coefficient;
            bit_range left {0, 1}, right {0, 1};
        };

        using modular_equation = std::vector<modular_term>;

        enum class modular_output { expanded, compact };

        struct modular_operation {
            struct reduction {
                bit_range quotient;
                std::size_t shift;    // Offset of this equation's signed residual in the group.
            };

            struct group {
                std::size_t begin, end, modulus_bits;    // Consecutive equations, modulus 2^modulus_bits.
                bit_range carry;
            };

            unsigned limb_bits;
            std::vector<modular_equation> equations;
            std::vector<reduction> reductions;
            std::vector<group> groups;
            std::size_t widest_row = 0;
        };

        // Allocate consecutive unknown slots while keeping room for w[0] in the witness length.
        static bit_range reserve_bits(system_type &system, std::size_t count) {
            if (system.unknowns >= std::numeric_limits<std::size_t>::max() - count) {
                throw std::length_error("BQS witness dimension overflow");
            }
            const bit_range range {system.unknowns + 1, count};
            system.unknowns += count;
            return range;
        }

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

        // When enabled is one, require the witness bits to encode value, least-significant bit first.
        // When enabled is zero, any bit pattern satisfies this row.
        // The row enforces enabled * (ones - signed_sum) = 0. The difference counts mismatched bits
        // and is at most bits.size, below the BN254 scalar modulus.
        static void constrain_bits_if(system_type &system, bit_range bits, const integer_type &value,
                                      const typename system_type::linear_combination_type &enabled) {
            if (bits.first == 0 || bits.first > system.unknowns || bits.size == 0 ||
                bits.size - 1 > system.unknowns - bits.first || value < 0 || (value >> bits.size) != 0) {
                throw std::invalid_argument("expected reserved BQS bits and a fitting public integer");
            }
            form_type signed_sum;
            signed_sum.terms.reserve(bits.size);
            const auto one = scalar_type::one();
            const auto minus_one = -one;
            std::size_t ones = 0;
            for (std::size_t j = 0; j < bits.size; ++j) {
                const bool set = boost::multiprecision::bit_test(value, j);
                signed_sum.add_term(variable_type(bits.first + j), set ? one : minus_one);
                ones += set;
            }
            typename system_type::constraint_type row;
            row.products.emplace_back(std::move(signed_sum), enabled);
            row.c = enabled * scalar_type(ones);
            system.constraints.emplace_back(std::move(row));
        }

        // Pin a word to a canonical public integer.
        static canonical_word constant(system_type &system, const integer_type &value) {
            if (value < 0 || value >= modulus()) {
                throw std::invalid_argument("noncanonical base-field constant");
            }
            system_type rows {system.unknowns, {}};
            const auto bits = reserve_word(rows);
            constrain_bits_if(rows, bits, value, variable_type(0));
            append(system, rows);
            return {bits, {}, {}};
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

        // Constrain a*b = result + p*quotient for two previously constrained canonical words.
        static product_operation multiply(system_type &system, const canonical_word &a, const canonical_word &b) {
            return constrain_product(system, a.bits, b.bits);
        }

        // A required inverse has a canonical result and satisfies a*result = 1 + p*quotient.
        static product_operation inverse(system_type &system, const canonical_word &a) {
            return constrain_product(system, a.bits, std::nullopt);
        }

        // Require every equation to vanish modulo p on the supplied words. A width of zero chooses
        // between one and two bits using the auxiliary-bit and row cost for the complete operation.
        static modular_operation constrain_modular(system_type &system, std::vector<modular_equation> equations,
                                                   unsigned limb_bits = 0,
                                                   modular_output output = modular_output::expanded) {
            for (auto &equation : equations) {
                for (auto &term : equation) {
                    for (auto word : {term.left, term.right}) {
                        if (word.size && word != bit_range {0, 1} &&
                            (word.first == 0 || word.first > system.unknowns || word.size > word_bits ||
                             word.size - 1 > system.unknowns - word.first)) {
                            throw std::invalid_argument("expected reserved modular operand bits");
                        }
                    }
                    if (term.right == bit_range {0, 1}) {
                        std::swap(term.left, term.right);    // Keep linear terms out of the product list.
                    }
                    term.coefficient %= modulus();
                    if (term.coefficient < 0) {
                        term.coefficient += modulus();
                    }
                }
                std::erase_if(equation, [](const auto &term) {
                    return term.coefficient == 0 || !term.left.size || !term.right.size;
                });
            }
            std::optional<modular_operation> best;
            for (unsigned width : {1U, 2U}) {
                if (!limb_bits || limb_bits == width) {
                    auto candidate = plan_modular(equations, width);
                    if (candidate && (!best || modular_cost(*candidate) < modular_cost(*best))) {
                        best = std::move(candidate);
                    }
                }
            }
            if (!best) {
                throw std::invalid_argument("no admissible one- or two-bit layout for modular equations");
            }
            best->equations = std::move(equations);
            system_type rows {system.unknowns, {}};
            for (auto &reduction : best->reductions) {
                reduction.quotient = reserve_bits(rows, reduction.quotient.size);
            }
            for (auto &group : best->groups) {
                group.carry = reserve_bits(rows, group.carry.size);
            }
            if (output == modular_output::expanded) {
                expand_modular(rows, *best);
            }
            append(system, rows);
            return std::move(*best);
        }

        // Read and validate a canonical operand before writing dependent witness slots.
        static integer_type read_operand(const witness_type &witness, bit_range bits) {
            auto value = bits.read(witness);
            if (value >= modulus()) {
                throw std::invalid_argument("noncanonical base-field operand");
            }
            return value;
        }

        // Fill the value bits and, for a range-checked word, its slack and carries.
        static void assign(witness_type &witness, const canonical_word &word, const integer_type &value) {
            if (value < 0 || value >= modulus()) {
                throw std::invalid_argument("noncanonical base-field integer");
            }
            word.check_extent(witness);
            word.bits.write(witness, value);
            if (word.slack.size != 0) {
                const integer_type slack = range_bound() - value;
                word.slack.write(witness, slack);
                assign_carries(witness, word.carries, value, slack, false);
            }
        }

        // Read the operands and fill the canonical result, reduction bit, and carries.
        static void assign(witness_type &witness, const linear_operation &op) {
            const integer_type left = read_operand(witness, op.left);
            const integer_type right = read_operand(witness, op.right);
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

        // Divide the exact product by p and fill the signed carries from the least-significant column up.
        static void assign(witness_type &witness, const product_operation &op) {
            const integer_type left = read_operand(witness, op.left);
            if (!op.right && left == 0) {
                throw std::invalid_argument("base-field inverse of zero");
            }
            const integer_type right =
                op.right ? read_operand(witness, *op.right) : boost::multiprecision::inverse_mod(left, modulus());
            // For a single limb the quotient is the last allocated range.
            const auto &last_range = op.carries.empty() ? op.quotient : op.carries.back();
            last_range.check_extent(witness);
            integer_type quotient, remainder;
            boost::multiprecision::divide_qr(left * right, modulus(), quotient, remainder);
            assign(witness, op.result, op.right ? remainder : right);
            op.quotient.write(witness, quotient);

            const integer_type radix = integer_type(1) << LimbBits;
            const integer_type bias = integer_type(1) << (product_carry_bits - 1);
            integer_type carry = 0;
            for (std::size_t column = 0; column < op.carries.size(); ++column) {
                carry -= digit(remainder, column);
                for_each_limb_product(column, [&](std::size_t i, std::size_t k) {
                    carry += integer_type(digit(left, i)) * digit(right, k);
                    carry -= integer_type(digit(modulus(), i)) * digit(quotient, k);
                });
                carry /= radix;    // Exact even for negative columns, since left*right = remainder + p*quotient.
                op.carries[column].write(witness, bias + carry);
            }
        }

        // Compute the exact integer quotients and shared carries before writing any witness slot.
        static void assign(witness_type &witness, const modular_operation &op) {
            if (witness.empty() || !witness[0].is_one()) {
                throw std::invalid_argument("expected constant one in BQS witness");
            }
            std::vector<integer_type> quotients, carries;
            for (std::size_t i = 0; i < op.equations.size(); ++i) {
                op.reductions[i].quotient.check_extent(witness);
                const auto sum = modular_sum(witness, op.equations[i], op.limb_bits, 0, word_mask());
                integer_type quotient, remainder;
                boost::multiprecision::divide_qr(sum, modulus(), quotient, remainder);
                if (remainder != 0) {
                    throw std::invalid_argument("unsatisfied base-field congruence");
                }
                quotients.push_back(std::move(quotient));
            }
            for (const auto &group : op.groups) {
                group.carry.check_extent(witness);
                const integer_type mask = (integer_type(1) << group.modulus_bits) - 1;
                integer_type sum = 0;
                for (auto i = group.begin; i < group.end; ++i) {
                    const auto &reduction = op.reductions[i];
                    sum += modular_sum(witness, op.equations[i], op.limb_bits, reduction.shift, mask);
                    for (std::size_t j = 0; j < reduction.quotient.size; ++j) {
                        if (boost::multiprecision::bit_test(quotients[i], j)) {
                            sum += quotient_residue(reduction.shift + j, mask);
                        }
                    }
                }
                carries.emplace_back(sum >> group.modulus_bits);
            }
            for (std::size_t i = 0; i < quotients.size(); ++i) {
                op.reductions[i].quotient.write(witness, quotients[i]);
            }
            for (std::size_t i = 0; i < carries.size(); ++i) {
                op.groups[i].carry.write(witness, carries[i]);
            }
        }

        // Append a completed batch built starting at system.unknowns and adopt its final witness dimension.
        static void append(system_type &system, system_type &rows) {
            system.constraints.insert(system.constraints.end(), std::make_move_iterator(rows.constraints.begin()),
                                      std::make_move_iterator(rows.constraints.end()));
            system.unknowns = rows.unknowns;
        }

    private:
        using form_type = typename system_type::linear_combination_type;
        using variable_type = typename form_type::variable_type;

        // Return the base-field modulus p as an integer for limb arithmetic.
        static const integer_type &modulus() {
            static const integer_type value = algebra::fields::field_characteristic<BaseField>();
            return value;
        }

        static const integer_type &scalar_modulus() {
            static const integer_type value = algebra::fields::field_characteristic<scalar_field_type>();
            return value;
        }

        static const integer_type &word_mask() {
            static const integer_type mask = (integer_type(1) << word_bits) - 1;
            return mask;
        }

        static std::size_t bits_needed(const integer_type &value) {
            return value == 0 ? 0 : boost::multiprecision::msb(value) + 1;
        }

        // Enumerate the split factor's limbs, including a possibly shorter top limb.
        template<typename Visit>
        static void for_each_modular_limb(bit_range word, unsigned width, Visit visit) {
            for (std::size_t i = 0; i < word.size; i += width) {
                visit(bit_range {word.first + i, std::min<std::size_t>(width, word.size - i)}, i);
            }
        }

        // The first row gives E_i = t_i*r, with |t_i| <= bound_i. Choose disjoint binary offsets
        // for the t_i. The group row checks their shifted sum modulo a power of two greater than
        // twice its absolute bound. Since r is odd, this forces every t_i to be zero.
        struct modular_group_bounds {
            std::set<bit_range> limbs;
            integer_type residual_bound = 0, mass = 0;
            std::size_t next_shift = 0, modulus_bits = 0, carry_bits = 0;

            // Extend the group only if the product count and both integer bounds still fit.
            bool include(const std::set<bit_range> &left_limbs, const integer_type &term_mass,
                         const integer_type &bound) {
                const auto extra = std::count_if(left_limbs.begin(), left_limbs.end(),
                                                 [&](auto limb) { return !limbs.contains(limb); });
                if (limbs.size() + extra > product_limit) {
                    return false;
                }
                const integer_type total_bound = residual_bound + (bound << next_shift);
                const auto mu = bits_needed(2 * total_bound);
                const integer_type total_mass = mass + term_mass;
                const integer_type max_sum = total_mass * ((integer_type(1) << mu) - 1);
                const auto bits = bits_needed(max_sum >> mu);
                // Both nonnegative sides of G = carry * 2^mu must fit in Fr for *all* carry bits.
                if (max_sum >= scalar_modulus() || (((integer_type(1) << bits) - 1) << mu) >= scalar_modulus()) {
                    return false;
                }
                limbs.insert(left_limbs.begin(), left_limbs.end());
                mass = total_mass;
                residual_bound = total_bound;
                next_shift += bits_needed(bound);
                modulus_bits = mu;
                carry_bits = bits;
                return true;
            }
        };

        // Size the rows from public bit ranges before allocating auxiliaries or expanding coefficients.
        static std::optional<modular_operation> plan_modular(const std::vector<modular_equation> &equations,
                                                             unsigned width) {
            modular_operation plan {width, {}, {}, {}};
            modular_group_bounds group;
            std::size_t begin = 0;
            const auto finish = [&](std::size_t end) {
                // If every |E_i| < r, the individual rows already establish integer equality.
                if (group.modulus_bits) {
                    plan.groups.push_back({begin, end, group.modulus_bits, {0, group.carry_bits}});
                    plan.widest_row = std::max({plan.widest_row, std::size_t(1), group.limbs.size()});
                }
                group = {};
                begin = end;
            };
            for (std::size_t i = 0; i < equations.size(); ++i) {
                integer_type mass = 0;
                std::set<bit_range> left_limbs;
                for (const auto &term : equations[i]) {
                    for_each_modular_limb(term.left, width, [&](auto limb, auto) {
                        // Each right bit can contribute its coefficient up to the maximum left digit times.
                        mass += ((1U << limb.size) - 1) * term.right.size;
                        if (limb.first != 0) {
                            left_limbs.insert(limb);
                        }
                    });
                }
                // Each of the mass units weighs at most p-1, so an honest S/p is strictly below mass.
                plan.widest_row = std::max({plan.widest_row, std::size_t(1), left_limbs.size()});
                const auto qbits = mass == 0 ? 0 : bits_needed(mass - 1);
                const integer_type max_sum = mass * (modulus() - 1);
                const integer_type max_qp = ((integer_type(1) << qbits) - 1) * modulus();
                const integer_type bound = std::max(max_sum, max_qp) / scalar_modulus();
                auto shift = group.next_shift;
                if (!group.include(left_limbs, mass + qbits, bound)) {
                    finish(i);
                    shift = 0;
                    if (!group.include(left_limbs, mass + qbits, bound)) {
                        return std::nullopt;
                    }
                }
                plan.reductions.push_back({{0, qbits}, shift});
            }
            finish(equations.size());
            return plan;
        }

        // Marginal ciphertext bits scaled by 11, for 2,048-element cosets and packing in groups of 11.
        // Inputs are common to both candidates. Final row padding is applied once to the complete system.
        static integer_type modular_cost(const modular_operation &op) {
            integer_type bits = 0;
            for (const auto &r : op.reductions) {
                bits += r.quotient.size;
            }
            for (const auto &g : op.groups) {
                bits += g.carry.size;
            }
            return bits * (11 * (224 * 766 + 255) + 255) +
                   integer_type(op.reductions.size() + op.groups.size()) * 255 * (2048 + 2047);
        }

        // Compute c*2^j mod p once per exponent. A limb at offset i uses weights i through i+right.size-1.
        template<typename Value, typename Convert>
        static std::vector<Value> modular_weights(const modular_term &term, Convert convert) {
            const auto count = term.left.size + term.right.size - 1;
            std::vector<Value> weights;
            weights.reserve(count);
            integer_type c = term.coefficient;
            for (std::size_t j = 0; j < count; ++j) {
                weights.push_back(convert(c));
                c <<= 1;
                if (c >= modulus()) {
                    c -= modulus();
                }
            }
            return weights;
        }

        // Convert a nonnegative integer coefficient through the native BN254 scalar backend.
        static scalar_type as_scalar(const integer_type &coefficient) {
            using integral = scalar_field_type::integral_type;
            using backend = integral::backend_type::cpp_int_type;
            const integer_type value = coefficient < scalar_modulus() ? coefficient : coefficient % scalar_modulus();
            integral result;
            result.backend().from_cpp_int(backend(value.backend()));
            return scalar_type(result);
        }

        // Nonnegative residue of a negative quotient-bit coefficient for the shared carry equation.
        static integer_type quotient_residue(std::size_t exponent, const integer_type &mask) {
            return (-(modulus() << exponent)) & mask;
        }

        struct modular_row {
            std::map<bit_range, form_type> right_factors;
            form_type rhs;

            // Collect all terms sharing a left limb. Move affine terms to the right with the opposite sign.
            void add(const modular_equation &equation, unsigned width, std::size_t shift, const integer_type &mask) {
                for (const auto &term : equation) {
                    const bool linear = term.left.first == 0;
                    const auto weights = modular_weights<scalar_type>(term, [&](const auto &c) {
                        const auto value = as_scalar((c << shift) & mask);
                        return linear ? -value : value;
                    });
                    for_each_modular_limb(term.left, width, [&](auto limb, auto offset) {
                        auto &form = linear ? rhs : right_factors[limb];
                        for (std::size_t j = 0; j < term.right.size; ++j) {
                            if (!weights[offset + j].is_zero()) {
                                // The weight is already in Fr. Copy it directly into the sparse term.
                                auto &entry = form.terms.emplace_back(variable_type(term.right.first + j));
                                entry.coeff = weights[offset + j];
                            }
                        }
                    });
                }
            }

            // Emit in limb order. A purely affine BQS row still needs one zero product.
            void append_to(system_type &rows) {
                auto &row = rows.constraints.emplace_back();
                row.c = std::move(rhs);
                row.products.reserve(right_factors.size());
                for (auto &[limb, right] : right_factors) {
                    row.products.emplace_back(packed(limb), std::move(right));
                }
                if (row.products.empty()) {
                    row.products.emplace_back();
                }
            }
        };

    public:
        // Expand a compiled operation at its original absolute slots. The same emitter serves
        // standalone gadgets and a complete verifier streamed one batch at a time.
        static void expand_modular(system_type &rows, const modular_operation &op) {
            for (std::size_t i = 0; i < op.equations.size(); ++i) {
                const auto q = op.reductions[i].quotient;
                modular_row row;
                row.add(op.equations[i], op.limb_bits, 0, word_mask());
                math::add_scaled(row.rhs, as_scalar(modulus()), packed(q));
                row.append_to(rows);
            }
            for (const auto &group : op.groups) {
                const integer_type radix = integer_type(1) << group.modulus_bits;
                const integer_type mask = radix - 1;
                modular_row row;
                for (auto i = group.begin; i < group.end; ++i) {
                    const auto &r = op.reductions[i];
                    row.add(op.equations[i], op.limb_bits, r.shift, mask);
                    for (std::size_t j = 0; j < r.quotient.size; ++j) {
                        row.rhs.add_term(variable_type(r.quotient.first + j),
                                         -as_scalar(quotient_residue(r.shift + j, mask)));
                    }
                }
                math::add_scaled(row.rhs, as_scalar(radix), packed(group.carry));
                row.append_to(rows);
            }
        }

    private:
        // Evaluate the same weighted limbs as integers; internal words may be any encoded representative.
        static integer_type modular_sum(const witness_type &w, const modular_equation &equation, unsigned width,
                                        std::size_t shift, const integer_type &mask) {
            const auto read = [&](bit_range range) -> integer_type { return range.first ? range.read(w) : 1; };
            integer_type sum = 0;
            for (const auto &term : equation) {
                const auto left = read(term.left), right = read(term.right);
                const auto weights = modular_weights<integer_type>(
                    term, [&](const auto &c) -> integer_type { return (c << shift) & mask; });
                for_each_modular_limb(term.left, width, [&](auto limb, auto offset) {
                    const unsigned digit = static_cast<unsigned>((left >> offset) & ((1U << limb.size) - 1));
                    if (digit) {
                        for (std::size_t j = 0; j < term.right.size; ++j) {
                            if (boost::multiprecision::bit_test(right, j)) {
                                sum += digit * weights[offset + j];
                            }
                        }
                    }
                });
            }
            return sum;
        }

        // When a sum needs reduction, adding 2^word_bits - p subtracts p from its low word.
        static const integer_type &complement() {
            static const integer_type value = (integer_type(1) << word_bits) - modulus();
            return value;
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

        // Extract a radix-2^LimbBits digit. Columns above a nonnegative integer are zero.
        static std::uint64_t digit(const integer_type &value, std::size_t column) {
            static const integer_type mask = (integer_type(1) << LimbBits) - 1;
            return static_cast<std::uint64_t>((value >> (column * LimbBits)) & mask);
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

        // Pack the available bits in one limb. Missing high limbs contribute zero.
        static form_type limb(bit_range word, std::size_t column) {
            const auto offset = column * LimbBits;
            if (offset >= word.size) {
                return {};
            }
            return packed({word.first + offset, std::min(LimbBits, word.size - offset)});
        }

        // Visit each pair of limb indices i+k = column in increasing order of i.
        template<typename Visit>
        static void for_each_limb_product(std::size_t column, Visit visit) {
            const auto last = std::min(column, limb_count - 1);
            for (std::size_t i = column - last; i <= last; ++i) {
                visit(i, column - i);
            }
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

        // Each column enforces sum(a_i*b_k) = z_j + sum(p_i*u_k) + L*h[j+1] - h[j], with L=2^LimbBits.
        static product_operation constrain_product(system_type &system, bit_range left,
                                                   std::optional<bit_range> right) {
            // For n limbs, |h| <= n*(L-1)+1 by induction, since each convolution is <= n*(L-1)^2.
            // Let B = 2^(product_carry_bits-1). Even for arbitrary encoded carries in [-B,B-1], the absolute
            // column residual is <= n*(L-1)^2 + (L-1) + (L+1)*B < 4*L*B (2^133 on BN254).
            static_assert(LimbBits + product_carry_bits + 1 < scalar_field_type::modulus_bits);
            system_type rows {system.unknowns, {}};
            // Once z is canonical, exact integer equality fixes u=floor(a*b/p), which fits a single word.
            product_operation op {left, right, constrain_word(rows, reserve_word(rows)), reserve_word(rows), {}};
            for (auto &carry : op.carries) {
                carry = reserve_bits(rows, product_carry_bits);
            }
            const auto factor = right.value_or(op.result.bits);
            const auto remainder = right ? op.result.bits : bit_range {0, 1};    // w[0] supplies the public one.
            const scalar_type radix(scalar_field_type::integral_type(1) << LimbBits);
            const scalar_type bias(scalar_field_type::integral_type(1) << (product_carry_bits - 1));
            form_type incoming;    // h[0] = 0.
            for (std::size_t column = 0; column <= op.carries.size(); ++column) {
                auto &row = rows.constraints.emplace_back();
                form_type outgoing;    // The highest product column has zero outgoing carry.
                if (column < op.carries.size()) {
                    outgoing = packed(op.carries[column]) - form_type(bias);
                }
                row.c = limb(remainder, column) + outgoing * radix - incoming;
                for_each_limb_product(column, [&](std::size_t i, std::size_t k) {
                    row.products.emplace_back(limb(left, i), limb(factor, k));
                    if (const auto coefficient = digit(modulus(), i); coefficient != 0) {
                        math::add_scaled(row.c, scalar_type(coefficient), limb(op.quotient, k));
                    }
                });
                incoming = std::move(outgoing);
            }
            append(system, rows);
            return op;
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
