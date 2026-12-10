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
#include <cstddef>
#include <stdexcept>
#include <utility>
#include <vector>

#include <nil/crypto3/algebra/fields/field_order.hpp>
#include <nil/crypto3/zk/snark/reductions/groth16_to_bqs/miller_loop.hpp>

namespace nil::crypto3::zk::snark::reductions {

    /**
     * In the quotient Q of Fp12* by Fp6*, compare the folded Miller result [M]/Z^m with [H] Z^(p-p²+p³),
     * where native final exponentiation sends H to the public target T. This enforces
     * Z^lambda = [M/H] for lambda = m+p-p²+p³. The cyclic group Q has order r*h = p^6+1.
     * Native final exponentiation kills Fp6* and maps Q onto GT of order r. Since gcd(lambda,r*h)=r,
     * the lambda powers and the kernel of final exponentiation are the same unique subgroup of order h.
     */
    struct groth16_bqs_pairing_check {
        using loop = groth16_bqs_miller_loop;
        using lines = loop::lines;
        using statement = lines::statement;
        using curve = statement::curve_type;
        using extension = loop::extension;
        using fp = extension::fp;
        using native = extension::native_type;
        using coordinate = extension::coordinate;
        using integer = fp::integer_type;

        native preimage;
        coordinate root {};
        std::vector<loop::operation> products;    // The last product writes its equations against the Miller output.
        std::size_t first_auxiliary = 0, required_witness_size = 0;

        // In GT the native exponent is invertible modulo r. Its hard part uses the BN multiplier
        // 2u(6u²+3u+1) documented in the alt_bn128 final-exponentiation chain.
        static native target_preimage(const native &target) {
            if (target.is_one()) {
                return native::one();
            }
            static const integer inverse = []() -> integer {
                const integer r = algebra::fields::field_characteristic<curve::scalar_field_type>();
                const integer u(lines::params::final_exponent_z.backend().to_cpp_int());
                const integer exact(lines::params::final_exponent.backend().to_cpp_int());
                const integer exponent = (exact * 2 * u * (6 * u * u + 3 * u + 1)) % r;
                return boost::multiprecision::inverse_mod(exponent, r);
            }();
            const auto h = target.pow(inverse);
            if (algebra::final_exponentiation<curve>(h) != target) {
                throw std::invalid_argument("invalid native BN254 pairing target");
            }
            return h;
        }

        // Inline all three Frobenius maps on the shared root words. The final product uses the
        // existing folded-result words, so its six coefficient equations enforce equality directly.
        template<typename Consume>
        static groth16_bqs_pairing_check constrain_batches(std::size_t unknowns, const statement &st,
                                                           const loop &folded, Consume consume,
                                                           fp::modular_output output = fp::modular_output::expanded) {
            if (folded.prefixes.empty() || !folded.required_witness_size ||
                unknowns < folded.required_witness_size - 1) {
                throw std::invalid_argument("incompatible folded Miller layout");
            }
            const auto root = folded.root, folded_result = folded.prefixes.back();
            root.check_extent(unknowns + 1);
            folded_result.check_extent(unknowns + 1);
            groth16_bqs_pairing_check check {
                .preimage = target_preimage(st.pairing_target), .root = root, .first_auxiliary = unknowns + 1};
            fp::system_type rows {unknowns, {}};
            using linear = extension::linear_coordinate;
            const auto emit = [&](const linear &x, const linear &y, coordinate z, bool inverse_y = false) {
                auto equations = extension::product_equations(x, y, z, false, inverse_y);
                const auto &op =
                    check.products.emplace_back(z, fp::constrain_modular(rows, std::move(equations), 0, output));
                const auto next = rows.unknowns;
                consume(rows, op);
                rows = {next, {}};
            };
            auto first = extension::linear_terms(root, 1);
            if (!check.preimage.is_one()) {
                // A nonidentity GT element has finite coordinate a/b since GT has odd prime order
                // r and intersects Fp6* only in one. Bind this public constant through w[0].
                linear h {};
                h[0] = {{0, 1}, check.preimage.data[0] * check.preimage.data[1].inversed()};
                const auto intermediate = extension::reserve(rows);
                emit(h, first, intermediate);
                first = extension::linear_terms(intermediate);
            }
            const auto second = extension::reserve(rows);
            emit(first, extension::linear_terms(root, 2), second, true);
            emit(extension::linear_terms(second), extension::linear_terms(root, 3), folded_result);
            check.required_witness_size = rows.unknowns + 1;
            return check;
        }

        // Append the terminal checks atomically after the caller's root and Miller output slots.
        static groth16_bqs_pairing_check constrain(fp::system_type &system, const statement &st, const loop &folded) {
            fp::system_type rows {system.unknowns, {}};
            auto check = constrain_batches(system.unknowns, st, folded,
                                           [&](auto &batch, const auto &) { fp::append(rows, batch); });
            fp::append(system, rows);
            return check;
        }

        // Extract a root in the order-h subgroup, then walk its order-r coset deterministically.
        // At a prefix k every Miller product, including the intermediate between its two lines,
        // varies by K^(-k) as the root varies by K. The terminal exponents are p, p-p², p-p²+p³.
        // Each is nonzero modulo r on this schedule, so each required finite chart excludes at most
        // one of the r roots. Allow one trial beyond the number of potentially excluded roots.
        template<typename LinesAt>
        static native select_root(const native &preimage, LinesAt lines_at) {
            const auto residue = loop::miller_class(lines_at) * preimage.unitary_inversed();
            if (algebra::final_exponentiation<curve>(residue) != native::one()) {
                throw std::invalid_argument("Miller product does not match the public pairing target");
            }
            static const integer inverse = []() -> integer {
                const integer p = algebra::fields::field_characteristic<curve::base_field_type>();
                const integer r = algebra::fields::field_characteristic<curve::scalar_field_type>();
                const integer h_order = (algebra::fields::field_order<extension::sextic_type>() + 1) / r;
                const integer m(lines::params::ate_loop_count.backend().to_cpp_int());
                const integer lambda = m + p - p * p + p * p * p;
                // gcd(lambda,h)=1, so exponentiating by its inverse recovers a root of every residue.
                return boost::multiprecision::inverse_mod(integer(lambda % h_order), h_order);
            }();
            auto z = residue.pow(inverse);
            const auto max_excluded = 1 + 3 * lines::schedule().size() + 3;
            for (std::size_t trial = 0; trial <= max_excluded; ++trial) {
                if (!z.data[1].is_zero()) {
                    const auto tail = terminal_values(preimage, z);
                    bool finite =
                        std::none_of(tail.begin(), tail.end(), [](const native &v) { return v.data[1].is_zero(); });
                    loop::evaluate(z, lines_at, [&](const native &v) { finite = finite && !v.data[1].is_zero(); });
                    if (finite) {
                        return z;
                    }
                }
                // The reduced pairing of the generators has order r both in GT and in Q.
                static const native generator = algebra::pair_reduced<curve>(statement::g1_type::value_type::one(),
                                                                             statement::g2_type::value_type::one())
                                                    .value();
                z *= generator;
            }
            throw std::logic_error("BN254 root chart coverage exhausted");
        }

        // After the line trace is lifted, fill the shared Z slots before running the folded loop.
        void assign_root(fp::witness_type &w, const lines &trace) const {
            root.check_extent(w.size());
            if (w.empty() || !w[0].is_one() || trace.steps.size() != lines::schedule().size()) {
                throw std::invalid_argument("invalid Miller line witness for root selection");
            }
            const auto z = select_root(preimage, [&](std::size_t i) { return trace.evaluated_lines(w, i); });
            extension::assign(w, root, z);
        }

        // After the folded loop is lifted, fill only the terminal intermediates and their carries.
        // The last modular check reads the output already supplied by that loop.
        void assign(fp::witness_type &destination) const {
            if (destination.size() < required_witness_size || first_auxiliary == 0 ||
                first_auxiliary > required_witness_size) {
                throw std::out_of_range("BQS witness too short for the pairing check");
            }
            fp::witness_type w(destination.begin(), destination.begin() + first_auxiliary);
            w.resize(required_witness_size, fp::scalar_type::zero());
            const auto values = terminal_values(preimage, extension::representative(w, root));
            std::size_t j = preimage.is_one() ? 1 : 0;
            for (const auto &op : products) {
                if (j < 2) {
                    extension::assign(w, op.result, values[j]);
                }
                fp::assign(w, op.checks);
                ++j;
            }
            std::copy(w.begin() + first_auxiliary, w.end(), destination.begin() + first_auxiliary);
        }

    private:
        // Conjugation represents the inverse of the p² power in Q.
        static std::array<native, 3> terminal_values(const native &h, const native &z) {
            const auto first = h * z.Frobenius_map(1);
            const auto second = first * z.Frobenius_map(2).unitary_inversed();
            return {first, second, second * z.Frobenius_map(3)};
        }
    };

}    // namespace nil::crypto3::zk::snark::reductions
