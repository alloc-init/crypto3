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
#include <functional>
#include <stdexcept>
#include <utility>

#include <nil/crypto3/zk/snark/reductions/groth16_to_bqs/fp2.hpp>
#include <nil/crypto3/zk/snark/reductions/groth16_to_bqs/statement.hpp>
#include <nil/crypto3/zk/snark/systems/ppzksnark/r1cs_gg_ppzksnark/proof.hpp>

namespace nil::crypto3::zk::snark::reductions {
    /** Affine proof coordinates and curve equations over BN254 Fp and Fp2. */
    struct groth16_bqs_points {
        using fp2 = groth16_bqs_fp2;
        using fp = fp2::fp;
        using statement = groth16_bqs_statement;
        using proof_type = r1cs_gg_ppzksnark_proof<statement::curve_type>;
        using policy_type = statement::proof_point_policy;

        template<typename Coordinate, typename Product, std::size_t Coefficients>
        struct point {
            Coordinate x, y;
            std::size_t identity;
            std::array<Product, 3> powers;                                 // x^2, x^3, y^2 in dependency order.
            std::array<fp::linear_operation, Coefficients> differences;    // Coefficients of y^2 - x^3.
        };

        using g1_point = point<fp::canonical_word, fp::product_operation, 1>;
        using g2_point = point<fp2::element, fp2::operation, 2>;

        g1_point a;
        g2_point b;
        g1_point c;
        policy_type policy;
        std::size_t required_witness_size;

        // Reserve slots 1..2032 first, then emit all range, curve and identity checks from the public policy.
        static groth16_bqs_points constrain(fp::system_type &system, policy_type policy) {
            if (system.unknowns != 0) {
                throw std::invalid_argument("Groth16 proof coordinates must start at witness slot one");
            }
            fp::system_type rows;
            std::array<fp::canonical_word, 8> words;
            for (auto &word : words) {
                word.bits = fp::reserve_word(rows);
            }
            for (auto &word : words) {
                word = fp::constrain(rows, word.bits);
            }
            const auto selectors = fp::reserve_bits(rows, 3);
            // The proof prefix stores the imaginary coefficient first for compatibility with external provers. Fp2
            // arithmetic uses (real, imag).
            auto a = constrain_g1(rows, words[0], words[1], selectors.first);
            auto b = constrain_g2(rows, {words[3], words[2]}, {words[5], words[4]}, selectors.first + 1);
            auto c = constrain_g1(rows, words[6], words[7], selectors.first + 2);
            if (policy == policy_type::finite_only) {
                fp::constrain_bits_if(rows, selectors, 0, variable_type(0));
            }
            fp::append(system, rows);
            return {std::move(a), std::move(b), std::move(c), policy, system.unknowns + 1};
        }

        // Validate all native inputs before writing the prefix, selectors or dependent arithmetic bits.
        void assign(fp::witness_type &w, const proof_type &proof) const {
            if (w.size() < required_witness_size) {
                throw std::out_of_range("BQS witness too short for Groth16 proof points");
            }
            if (!proof.is_well_formed() || (policy == policy_type::finite_only &&
                                            (proof.g_A.is_zero() || proof.g_B.is_zero() || proof.g_C.is_zero()))) {
                throw std::invalid_argument("invalid Groth16 proof point");
            }
            assign_point<fp>(w, a, proof.g_A, fp2::as_integer);
            assign_point<fp2>(w, b, proof.g_B, std::identity {});
            assign_point<fp>(w, c, proof.g_C, fp2::as_integer);
        }

        // Decode the eight canonical proof words in affine order. The all-zero coordinate
        // encoding and its identity bit must agree, including on the finite-only path.
        proof_type decode(const fp::witness_type &w) const {
            using fq = fp2::native_type::underlying_type;
            const auto read = [&](const fp::canonical_word &word) {
                const auto n = fp::read_operand(w, word.bits);
                fq::integral_type value;
                value.backend().from_cpp_int(fq::integral_type::backend_type::cpp_int_type(n.backend()));
                return fq(value);
            };
            const auto read2 = [&](const fp2::element &word) {
                return fp2::native_type(read(word.real), read(word.imag));
            };
            const auto point = [&]<typename Group>(const Group &zero, const auto &p, const auto &coordinate) {
                const auto x = coordinate(p.x), y = coordinate(p.y);
                const auto identity = fp::bit_range {p.identity, 1}.read(w) != 0;
                if (identity != (x.is_zero() && y.is_zero()) || (identity && policy == policy_type::finite_only)) {
                    throw std::invalid_argument("invalid Groth16 proof identity encoding");
                }
                return identity ? zero : Group(x, y);
            };
            using g1 = statement::g1_type::value_type;
            using g2 = statement::g2_type::value_type;
            proof_type proof {point(g1::zero(), a, read), point(g2::zero(), b, read2), point(g1::zero(), c, read)};
            if (!proof.is_well_formed() || !algebra::curves::detail::subgroup_check(proof.g_B)) {
                throw std::invalid_argument("invalid Groth16 proof coordinates");
            }
            return proof;
        }

    private:
        using form_type = fp::system_type::linear_combination_type;
        using variable_type = form_type::variable_type;

        // An identity has all-zero coordinates. Since b is nonzero, those coordinates also force identity.
        static form_type constrain_identity(fp::system_type &rows, std::size_t identity, fp::bit_range coordinates) {
            const form_type selector {variable_type(identity)};
            fp::constrain_bits_if(rows, coordinates, 0, selector);
            return form_type(variable_type(0)) - selector;
        }

        // On finite G1 points, the canonical difference y² - x³ must equal the native curve coefficient.
        static g1_point constrain_g1(fp::system_type &rows, fp::canonical_word x, fp::canonical_word y,
                                     std::size_t identity) {
            g1_point p {x, y, identity, {}, {}};
            const auto finite = constrain_identity(rows, identity, {x.bits.first, 2 * fp::word_bits});
            auto &[xx, xxx, yy] = p.powers;
            xx = fp::multiply(rows, x, x);
            xxx = fp::multiply(rows, xx.result, x);
            yy = fp::multiply(rows, y, y);
            auto &difference = p.differences[0];
            difference = fp::subtract(rows, yy.result, xxx.result);
            const auto &b = statement::g1_type::params_type::b;
            fp::constrain_bits_if(rows, difference.result.bits, fp::integer_type(b.backend().to_cpp_int()), finite);
            return p;
        }

        // On the finite twist, both canonical coefficients of y² - x³ must equal the native twist coefficient.
        static g2_point constrain_g2(fp::system_type &rows, fp2::element x, fp2::element y, std::size_t identity) {
            g2_point p {x, y, identity, {}, {}};
            const auto finite = constrain_identity(rows, identity, {x.imag.bits.first, 4 * fp::word_bits});
            auto &[xx, xxx, yy] = p.powers;
            xx = fp2::square(rows, x);
            xxx = fp2::multiply(rows, xx.result, x);
            yy = fp2::square(rows, y);
            auto &[real, imag] = p.differences;
            real = fp::subtract(rows, yy.result.real, xxx.result.real);
            imag = fp::subtract(rows, yy.result.imag, xxx.result.imag);
            const auto &b = statement::g2_type::params_type::b;
            fp::constrain_bits_if(rows, real.result.bits, fp2::as_integer(b.data[0]), finite);
            fp::constrain_bits_if(rows, imag.result.bits, fp2::as_integer(b.data[1]), finite);
            return p;
        }

        // Normalize projective points and encode every native identity as zero in all its coordinate words.
        template<typename Arithmetic, typename Layout, typename NativePoint, typename Convert>
        static void assign_point(fp::witness_type &w, const Layout &p, const NativePoint &point, Convert convert) {
            using field_value = typename NativePoint::field_type::value_type;
            const bool identity = point.is_zero();
            const auto affine = point.to_affine();
            Arithmetic::assign(w, p.x, convert(identity ? field_value::zero() : affine.X));
            Arithmetic::assign(w, p.y, convert(identity ? field_value::zero() : affine.Y));
            w[p.identity] = fp::scalar_type(identity ? 1 : 0);
            for (const auto &power : p.powers) {
                Arithmetic::assign(w, power);
            }
            for (const auto &difference : p.differences) {
                fp::assign(w, difference);
            }
        }
    };
}    // namespace nil::crypto3::zk::snark::reductions
