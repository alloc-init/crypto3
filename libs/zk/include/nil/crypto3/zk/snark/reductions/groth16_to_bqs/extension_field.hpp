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

#include <array>
#include <cstddef>
#include <optional>
#include <stdexcept>
#include <utility>
#include <vector>

#include <nil/crypto3/algebra/fields/fp12_2over3over2.hpp>
#include <nil/crypto3/zk/snark/reductions/groth16_to_bqs/fp2.hpp>

namespace nil::crypto3::zk::snark::reductions {

    /**
     * Write a nonzero BN254 Fp12 element as a + b*omega, with a and b in Fp6. The fixed basis element
     * omega satisfies omega^2 = v. Two elements represent the same class exactly when one is a nonzero
     * Fp6 multiple of the other.
     * When b != 0, dividing by b gives x + omega. The witness stores the finite coordinate x = a/b.
     * For example, 6 + 3*omega and 2 + omega both have coordinate 2.
     * When b = 0, a is a nonzero Fp6 scalar and its class is the identity [1].
     */
    struct groth16_bqs_extension_field {
        using fp2 = groth16_bqs_fp2;
        using fp = fp2::fp;
        using base_type = fp2::native_type::underlying_type;
        using native_type = algebra::fields::fp12_2over3over2<base_type::field_type>::value_type;
        using sextic_type = native_type::underlying_type;
        static constexpr std::size_t degree = sextic_type::field_type::arity;

        // For x = c0 + c1*v + c2*v^2, store the real and imaginary Fp words of c0, then c1, then c2.
        struct coordinate {
            std::size_t first;

            // Locate coefficient i in the six-word block.
            fp::bit_range operator[](std::size_t i) const {
                return {first + i * fp::word_bits, fp::word_bits};
            }

            // Validate the entire block before accessing any witness slot.
            void check_extent(std::size_t witness_size) const {
                if (first == 0 || first > witness_size || degree * fp::word_bits > witness_size - first) {
                    throw std::out_of_range("BQS witness too short for pairing class coordinate");
                }
            }

            bool operator==(const coordinate &) const = default;
        };

        // nullopt encodes [1] with zero witness slots. A finite coordinate with all six words zero represents [omega].
        using element = std::optional<coordinate>;
        enum class chart { finite, identity };

        // A product records both operands. Frobenius records only left. Empty inputs tell lifting to skip
        // the operation, as when multiplication by a public identity reuses the other operand's slots.
        struct operation {
            element result, left, right;
            unsigned frobenius_power = 0;    // Used for unary operations.
            fp::modular_operation checks {};
            std::size_t required_witness_size = 0;
        };

        // Reserve six 254-bit words. Each is read modulo p, so both 2 and p + 2 encode the coefficient 2.
        static coordinate reserve(fp::system_type &system) {
            return {fp::reserve_bits(system, degree * fp::word_bits).first};
        }

        // For finite inputs, (x + omega)(y + omega) = (x*y + v) + (x + y)*omega.
        // The compiler defaults to a finite output z and constrains z*(x + y) = x*y + v.
        // Requesting chart::identity requires the omega coefficient x + y to vanish.
        static operation multiply(fp::system_type &system, const element &x, const element &y,
                                  std::optional<chart> expected = std::nullopt) {
            for (const auto *input : {&x, &y}) {
                if (*input) {
                    (*input)->check_extent(system.unknowns + 1);
                }
            }
            if (!x || !y) {
                // The identity factor is public, so the product reuses the other operand's representation.
                const auto &result = x ? x : y;
                if (expected && (*expected == chart::finite) != result.has_value()) {
                    throw std::invalid_argument("incompatible output chart for a known identity factor");
                }
                return {.result = result, .required_witness_size = system.unknowns + 1};
            }

            fp::system_type rows {system.unknowns, {}};
            operation op {.left = x, .right = y};
            std::vector<fp::modular_equation> equations;
            if (expected == chart::identity) {
                equations.resize(degree);
                for (std::size_t i = 0; i < degree; ++i) {
                    // Both terms have coefficient one, giving x[i] + y[i] = 0 modulo p.
                    equations[i] = {{1, (*x)[i]}, {1, (*y)[i]}};
                }
            } else {
                op.result = reserve(rows);
                equations = product_equations(*x, *y, *op.result);
            }
            return finish(system, rows, std::move(op), std::move(equations));
        }

        // Setting y = x gives 2*x*z = x^2 + v for a finite square. At x = 0 the product is omega^2 = v,
        // an Fp6 scalar, so its output chart must be the identity.
        static operation square(fp::system_type &system, const element &x,
                                std::optional<chart> expected = std::nullopt) {
            return multiply(system, x, x, expected);
        }

        // Raising x + omega to p^k gives x^(p^k) + u*omega, where u = omega^(p^k)/omega is in Fp6.
        // Dividing by u restores the omega coefficient to one. This map is Fp-linear, so its values on
        // the six basis elements determine every output coefficient.
        static operation frobenius(fp::system_type &system, const element &x, unsigned power) {
            power %= 12;
            if (x) {
                x->check_extent(system.unknowns + 1);
            }
            if (!x || power == 0) {
                return {.result = x, .required_witness_size = system.unknowns + 1};
            }

            fp::system_type rows {system.unknowns, {}};
            operation op {.result = reserve(rows), .left = x, .frobenius_power = power};
            std::vector<fp::modular_equation> equations(degree);
            const auto terms = linear_terms(*x, power);
            for (std::size_t i = 0; i < degree; ++i) {
                add_term(equations, terms[i].coefficient, {0, 1}, terms[i].word);
                equations[i].push_back({-1, (*op.result)[i]});
            }
            return finish(system, rows, std::move(op), std::move(equations));
        }

        // The sixth Frobenius sends a + b*omega to a - b*omega. Their product a^2 - v*b^2 is a nonzero
        // Fp6 scalar in the identity class, so the conjugate represents the inverse class.
        static operation inverse(fp::system_type &system, const element &x) {
            return frobenius(system, x, 6);
        }

        // Return the native pair (x, 1) for a finite coordinate or (1, 0) for the identity class.
        static native_type representative(const fp::witness_type &witness, const element &x) {
            if (!x) {
                return native_type::one();
            }
            x->check_extent(witness.size());
            auto value = sextic_type::zero();
            using integral = base_type::integral_type;
            using backend = integral::backend_type::cpp_int_type;
            for (std::size_t i = 0; i < degree; ++i) {
                integral word;
                word.backend().from_cpp_int(backend((*x)[i].read(witness).backend()));
                value.data[i / 2].data[i % 2] = base_type(word);
            }
            return {value, sextic_type::one()};
        }

        // Check that a + b*omega is nonzero and matches the compiled chart. For a finite class, write a/b.
        static void assign(fp::witness_type &witness, const element &x, const native_type &value) {
            if (value.is_zero() || x.has_value() == value.data[1].is_zero()) {
                throw std::invalid_argument("native value outside the compiled pairing class chart");
            }
            if (x) {
                x->check_extent(witness.size());
                const auto theta = value.data[0] * value.data[1].inversed();
                for (std::size_t i = 0; i < degree; ++i) {
                    (*x)[i].write(witness, fp2::as_integer(theta.data[i / 2].data[i % 2]));
                }
            }
        }

        // Lift with native Fp12 arithmetic, then fill the exact modular quotients and shared carries.
        static void assign(fp::witness_type &witness, const operation &op) {
            if (witness.size() < op.required_witness_size) {
                throw std::out_of_range("BQS witness too short for pairing class operation");
            }
            if (witness.empty() || !witness[0].is_one()) {
                throw std::invalid_argument("expected constant one in BQS witness");
            }
            if (!op.left) {
                return;    // An aliased result already occupies its final slots.
            }
            auto value = representative(witness, op.left);
            if (!op.right) {
                value = value.Frobenius_map(op.frobenius_power);
            } else if (op.left == op.right) {
                value = value.squared();
            } else {
                value *= representative(witness, op.right);
            }
            assign(witness, op.result, value);
            fp::assign(witness, op.checks);
        }

        // Return the i-th Fp basis element of Fp6 in the same coefficient order as the witness.
        static sextic_type basis(std::size_t i) {
            auto e = sextic_type::zero();
            e.data[i / 2].data[i % 2] = base_type::one();
            return e;
        }

        // A finite coordinate expressed as a sum of weighted Fp words. Unused terms contribute zero.
        struct weighted_word {
            fp::bit_range word {};
            sextic_type coefficient = sextic_type::zero();
        };
        using linear_coordinate = std::array<weighted_word, degree>;

        // Express a finite coordinate or its p^power Frobenius directly in the original six words.
        static linear_coordinate linear_terms(const coordinate &x, unsigned power = 0) {
            linear_coordinate terms;
            for (std::size_t i = 0; i < degree; ++i) {
                terms[i] = {x[i], basis(i)};
            }
            if (power %= 12; power != 0) {
                const native_type omega(sextic_type::zero(), sextic_type::one());
                const auto scale = omega.Frobenius_map(power).data[1].inversed();
                for (auto &term : terms) {
                    term.coefficient = term.coefficient.Frobenius_map(power) * scale;
                }
            }
            return terms;
        }

        // Substitute both linear expressions directly in x*y + v - z*x - z*y = 0. The finite
        // coordinate zero represents [omega], including when every term of an operand vanishes.
        static std::vector<fp::modular_equation> product_equations(const linear_coordinate &x,
                                                                   const linear_coordinate &y, const coordinate &z,
                                                                   bool inverse_x = false, bool inverse_y = false) {
            std::vector<fp::modular_equation> equations(degree);
            add_term(equations, native_type::mul_by_non_residue(sextic_type::one()));
            for (std::size_t i = 0; i < degree; ++i) {
                const auto xi = inverse_x ? -x[i].coefficient : x[i].coefficient;
                const auto yi = inverse_y ? -y[i].coefficient : y[i].coefficient;
                for (std::size_t j = 0; j < degree; ++j) {
                    const auto yj = inverse_y ? -y[j].coefficient : y[j].coefficient;
                    const auto zj = basis(j);
                    add_term(equations, xi * yj, x[i].word, y[j].word);
                    add_term(equations, -xi * zj, x[i].word, z[j]);
                    add_term(equations, -yi * zj, y[i].word, z[j]);
                }
            }
            return equations;
        }

        static std::vector<fp::modular_equation> product_equations(const coordinate &x, const linear_coordinate &y,
                                                                   const coordinate &z, bool inverse_x = false,
                                                                   bool inverse_y = false) {
            return product_equations(linear_terms(x), y, z, inverse_x, inverse_y);
        }

        // An inverse class has coordinate -x, so the input signs require no extra witness words.
        // At y = -x the finite product equations would require x^2 = v.
        // Since v is a nonsquare in Fp6, the finite-output equations reject every inverse pair.
        static std::vector<fp::modular_equation> product_equations(const coordinate &x, const coordinate &y,
                                                                   const coordinate &z, bool inverse_x = false,
                                                                   bool inverse_y = false) {
            if (x != y || inverse_x != inverse_y) {
                return product_equations(linear_terms(x), linear_terms(y), z, inverse_x, inverse_y);
            }
            std::vector<fp::modular_equation> equations(degree);
            add_term(equations, native_type::mul_by_non_residue(sextic_type::one()));
            for (std::size_t i = 0; i < degree; ++i) {
                for (std::size_t j = 0; j < degree; ++j) {
                    const auto coefficient = basis(i) * basis(j);
                    add_term(equations, inverse_x ? coefficient.doubled() : -coefficient.doubled(), x[i], z[j]);
                    if (i <= j) {
                        // In x^2 each off-diagonal pair occurs twice with the same coefficient.
                        add_term(equations, i == j ? coefficient : coefficient.doubled(), x[i], x[j]);
                    }
                }
            }
            return equations;
        }

    private:
        // Add coefficient[i] * left * right to equation i. A default factor reads the constant w[0] = 1.
        static void add_term(std::vector<fp::modular_equation> &equations, const sextic_type &coefficient,
                             fp::bit_range left = {0, 1}, fp::bit_range right = {0, 1}) {
            for (std::size_t i = 0; i < degree; ++i) {
                const auto &c = coefficient.data[i / 2].data[i % 2];
                if (!c.is_zero()) {
                    equations[i].push_back({fp2::as_integer(c), left, right});
                }
            }
        }

        // Commit the output slots and all six exact coefficient checks as one operation.
        static operation finish(fp::system_type &system, fp::system_type &rows, operation op,
                                std::vector<fp::modular_equation> equations) {
            op.checks = fp::constrain_modular(rows, std::move(equations));
            op.required_witness_size = rows.unknowns + 1;
            fp::append(system, rows);
            return op;
        }
    };

}    // namespace nil::crypto3::zk::snark::reductions
