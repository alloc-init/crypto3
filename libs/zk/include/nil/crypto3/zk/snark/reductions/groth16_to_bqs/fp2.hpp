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

#include <array>
#include <cstddef>
#include <iterator>
#include <stdexcept>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

#include <nil/crypto3/algebra/fields/alt_bn128/base_field.hpp>
#include <nil/crypto3/algebra/fields/fp2.hpp>
#include <nil/crypto3/zk/snark/reductions/groth16_to_bqs/fp.hpp>

namespace nil::crypto3::zk::snark::reductions {

    /** BN254 quadratic extension arithmetic in the native basis (1, i), with i*i = -1. */
    struct groth16_bqs_fp2 {
        using fp = groth16_bqs_fp<>;
        using system_type = fp::system_type;
        using witness_type = fp::witness_type;
        using native_type = algebra::fields::fp2<algebra::fields::alt_bn128_base_field<254>>::value_type;

        // Each coefficient is a canonical Fp word already constrained in the same system.
        struct element {
            fp::canonical_word real, imag;
        };

        struct operation {
            element result;
            std::vector<std::variant<fp::linear_operation, fp::product_operation>> steps;
            // Up to two external operands, each in (real, imaginary) order. Unused ranges are empty.
            std::array<fp::bit_range, 4> inputs {};
            std::size_t required_witness_size = 0;
            bool requires_nonzero = false;
        };

        using inverse_operation = operation;

        struct public_constant {
            element result;
            native_type value;
        };

        // Constrain both coefficients of a public operand once. Its result can feed multiple products.
        static public_constant constant(system_type &system, const native_type &value) {
            return emit(system, [&](system_type &rows) {
                return public_constant {
                    {fp::constant(rows, as_integer(value.data[0])), fp::constant(rows, as_integer(value.data[1]))},
                    value};
            });
        }

        // Add the two pairs of coefficients independently.
        static operation add(system_type &system, const element &x, const element &y) {
            return compose(system, {x.real.bits, x.imag.bits, y.real.bits, y.imag.bits},
                           [&](system_type &rows, auto record) -> element {
                               return {record(fp::add(rows, x.real, y.real)), record(fp::add(rows, x.imag, y.imag))};
                           });
        }

        // (a + bi)(c + di) = (ac - bd) + (ad + bc)i. This needs only two modular sums.
        static operation multiply(system_type &system, const element &x, const element &y) {
            return compose(system, {x.real.bits, x.imag.bits, y.real.bits, y.imag.bits},
                           [&](system_type &rows, auto record) -> element {
                               const auto ac = record(fp::multiply(rows, x.real, y.real));
                               const auto bd = record(fp::multiply(rows, x.imag, y.imag));
                               const auto ad = record(fp::multiply(rows, x.real, y.imag));
                               const auto bc = record(fp::multiply(rows, x.imag, y.real));
                               return {record(fp::subtract(rows, ac, bd)), record(fp::add(rows, ad, bc))};
                           });
        }

        // (a + bi)^2 = (a + b)(a - b) + 2ab i.
        static operation square(system_type &system, const element &x) {
            return compose(system, {x.real.bits, x.imag.bits}, [&](system_type &rows, auto record) -> element {
                const auto sum = record(fp::add(rows, x.real, x.imag));
                const auto difference = record(fp::subtract(rows, x.real, x.imag));
                const auto ab = record(fp::multiply(rows, x.real, x.imag));
                return {record(fp::multiply(rows, sum, difference)), record(fp::add(rows, ab, ab))};
            });
        }

        // Reuse the real coefficient and constrain the negation of the imaginary coefficient.
        static operation conjugate(system_type &system, const element &x) {
            return compose(system, {x.real.bits, x.imag.bits}, [&](system_type &rows, auto record) -> element {
                return {x.real, record(fp::negate(rows, x.imag))};
            });
        }

        // (a + bi)^-1 = (a - bi)/(a^2 + b^2). On BN254, -1 is a nonsquare, so only zero has zero norm.
        static inverse_operation inverse(system_type &system, const element &x) {
            auto op = compose(system, {x.real.bits, x.imag.bits}, [&](system_type &rows, auto record) -> element {
                const auto aa = record(fp::multiply(rows, x.real, x.real));
                const auto bb = record(fp::multiply(rows, x.imag, x.imag));
                const auto norm = record(fp::add(rows, aa, bb));
                const auto norm_inverse = record(fp::inverse(rows, norm));
                const auto real = record(fp::multiply(rows, x.real, norm_inverse));
                const auto imag = record(fp::multiply(rows, x.imag, norm_inverse));
                return {real, record(fp::negate(rows, imag))};
            });
            op.requires_nonzero = true;
            return op;
        }

        // Check both destinations before writing a native value in (real, imaginary) order.
        static void assign(witness_type &witness, const element &x, const native_type &value) {
            x.real.check_extent(witness);
            x.imag.check_extent(witness);
            fp::assign(witness, x.real, as_integer(value.data[0]));
            fp::assign(witness, x.imag, as_integer(value.data[1]));
        }

        // Fill the two words fixed by the public rows.
        static void assign(witness_type &witness, const public_constant &c) {
            assign(witness, c.result, c.value);
        }

        // Validate the compiled layout and external operands before writing any intermediate.
        // For a required inverse, the norm inverse also enforces the nonzero condition in the rows.
        static void assign(witness_type &witness, const operation &op) {
            if (witness.size() < op.required_witness_size) {
                throw std::out_of_range("BQS witness too short for quadratic extension operation");
            }
            bool nonzero = false;
            for (const auto &bits : op.inputs) {
                const auto value = fp::read_operand(witness, bits);
                nonzero = nonzero || value != 0;
            }
            if (op.requires_nonzero && !nonzero) {
                throw std::invalid_argument("quadratic extension inverse of zero");
            }
            for (const auto &step : op.steps) {
                std::visit([&](const auto &base_op) { fp::assign(witness, base_op); }, step);
            }
        }

    private:
        // Take the canonical integer representative of a native base-field coefficient.
        static fp::integer_type as_integer(const native_type::underlying_type &coefficient) {
            return fp::integer_type(coefficient.to_integral().backend().to_cpp_int());
        }

        // Append a complete extension operation only after all its base-field rows have been built.
        template<typename Emit>
        static std::invoke_result_t<Emit, system_type &> emit(system_type &system, Emit build) {
            system_type rows {system.unknowns, {}};
            auto result = build(rows);
            system.constraints.insert(system.constraints.end(), std::make_move_iterator(rows.constraints.begin()),
                                      std::make_move_iterator(rows.constraints.end()));
            system.unknowns = rows.unknowns;
            return result;
        }

        // Each recorded result can be used as an operand by subsequent steps of the formula.
        template<typename Formula>
        static operation compose(system_type &system, std::array<fp::bit_range, 4> inputs, Formula formula) {
            return emit(system, [&](system_type &rows) {
                operation op;
                op.inputs = inputs;
                const auto record = [&](auto step) {
                    const auto word = step.result;
                    op.steps.emplace_back(std::move(step));
                    return word;
                };
                op.result = formula(rows, record);
                op.required_witness_size = rows.unknowns + 1;
                return op;
            });
        }
    };

}    // namespace nil::crypto3::zk::snark::reductions
