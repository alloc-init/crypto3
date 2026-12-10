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
#include <concepts>
#include <cstddef>
#include <stdexcept>
#include <type_traits>
#include <utility>
#include <vector>

#include <nil/crypto3/zk/snark/reductions/groth16_to_bqs/extension_field.hpp>
#include <nil/crypto3/zk/snark/reductions/groth16_to_bqs/miller_lines.hpp>

namespace nil::crypto3::zk::snark::reductions {

    /**
     * At the point [k]B store the class of M_k / Z^k, where M_k is the product of both partial
     * Miller functions. This folds the root power into the same squarings and multiplications as
     * the pairing. The two Frobenius additions contribute lines only, leaving the exponent at 6u+2.
     */
    struct groth16_bqs_miller_loop {
        using lines = groth16_bqs_miller_lines;
        using extension = groth16_bqs_extension_field;
        using fp = extension::fp;
        using coordinate = extension::coordinate;
        using native = extension::native_type;
        using sextic = extension::sextic_type;
        using line_pair = std::array<lines::line<lines::fq2>, 2>;    // Variable line, then fixed line.

        struct operation {
            coordinate result;
            fp::modular_operation checks;
        };

        coordinate root {};    // The caller reserves Z once and supplies it before lifting.
        std::vector<operation> operations;
        std::vector<coordinate> prefixes;    // One completed class per G2 step, including the odd table and tails.
        std::size_t required_witness_size = 0;

        // Stream one six-coordinate operation at a time. Its slots and all row indices are absolute.
        template<typename Consume>
        static groth16_bqs_miller_loop constrain_batches(std::size_t unknowns, const lines &trace, coordinate root,
                                                         Consume consume,
                                                         fp::modular_output output = fp::modular_output::expanded) {
            if (!trace.required_witness_size || unknowns < trace.required_witness_size - 1 ||
                trace.steps.size() != lines::schedule().size()) {
                throw std::invalid_argument("incompatible Miller line layout");
            }
            root.check_extent(unknowns + 1);
            groth16_bqs_miller_loop loop {.root = root};
            fp::system_type rows {unknowns, {}};
            const auto emit = [&](coordinate x, const auto &y, bool inverse_x = false, bool inverse_y = false) {
                const auto z = extension::reserve(rows);
                auto equations = extension::product_equations(x, y, z, inverse_x, inverse_y);
                const auto &op =
                    loop.operations.emplace_back(z, fp::constrain_modular(rows, std::move(equations), 0, output));
                const auto next = rows.unknowns;
                consume(rows, op);
                rows = {next, {}};
                return z;
            };
            const auto apply = [&](std::size_t i, coordinate x) {
                const auto &s = trace.steps[i];
                // L = 1 + omega*(-s + h*v). Multiplying by omega gives the finite coordinate
                // -s*v + h*v^2, even for a neutral line. The two extra omegas multiply to v in Fp6,
                // so their product disappears from the completed pairing class.
                const extension::linear_coordinate variable {{{s.evaluated.slope[0], -extension::basis(2)},
                                                              {s.evaluated.slope[1], -extension::basis(3)},
                                                              {s.evaluated.intercept[0], extension::basis(4)},
                                                              {s.evaluated.intercept[1], extension::basis(5)}}};
                const auto zero = lines::fq2::zero();
                const extension::linear_coordinate fixed {{{trace.neg_c_x_over_y, {zero, -s.fixed.slope, zero}},
                                                           {trace.neg_c_inverse_y, {zero, zero, s.fixed.intercept}}}};
                return emit(emit(x, variable), fixed);
            };
            loop.prefixes = fold(root, emit, apply);
            loop.required_witness_size = rows.unknowns + 1;
            return loop;
        }

        // Replay each product in witness order. A neutral pairing supplies zero slope and intercept in its slot.
        // Conjugation implements inversion up to a nonzero factor in Fp6.
        template<typename LinesAt, typename Visit>
            requires std::same_as<std::remove_cvref_t<std::invoke_result_t<LinesAt &, std::size_t &>>, line_pair>
        static std::vector<native> evaluate(const native &root, LinesAt lines_at, Visit visit) {
            if (root.data[1].is_zero()) {
                throw std::invalid_argument("expected a finite Miller root coordinate");
            }
            return evaluate_native(root, lines_at, visit);
        }

        // Seeding the native walk with one gives [M] before the lifter has chosen Z.
        template<typename LinesAt>
            requires std::same_as<std::remove_cvref_t<std::invoke_result_t<LinesAt &, std::size_t &>>, line_pair>
        static native miller_class(LinesAt lines_at) {
            return evaluate_native(native::one(), lines_at, [](const native &) { }).back();
        }

        // Read the previously lifted line coefficients and Z. Publish the outputs only after all
        // finite charts, exact quotients and carries succeed, so another root can be tried on failure.
        void assign(fp::witness_type &destination, const lines &trace) const {
            if (destination.size() < required_witness_size || operations.empty() ||
                operations.front().result.first >= required_witness_size) {
                throw std::out_of_range("BQS witness too short for the folded Miller loop");
            }
            const auto first = operations.front().result.first;
            fp::witness_type w(destination.begin(), destination.begin() + first);
            w.resize(required_witness_size, fp::scalar_type::zero());
            const auto lines_at = [&](std::size_t i) { return trace.evaluated_lines(w, i); };
            std::size_t index = 0;
            evaluate(extension::representative(w, root), lines_at, [&](const native &value) {
                const auto &op = operations.at(index++);
                extension::assign(w, op.result, value);
                fp::assign(w, op.checks);
            });
            std::copy(w.begin() + first, w.end(), destination.begin() + first);
        }

    private:
        template<typename LinesAt, typename Visit>
        static std::vector<native> evaluate_native(const native &seed, LinesAt &&lines_at, Visit &&visit) {
            const auto multiply = [&](const native &x, const native &y, bool inverse_x, bool inverse_y) {
                const auto a = inverse_x ? x.unitary_inversed() : x;
                const auto z =
                    &x == &y && inverse_x == inverse_y ? a.squared() : a * (inverse_y ? y.unitary_inversed() : y);
                visit(z);
                return z;
            };
            const auto apply = [&](std::size_t i, native x) {
                for (const auto &line : lines_at(i)) {
                    x *= native(sextic(lines::fq2::zero(), -line.slope, line.intercept), sextic::one());
                    visit(x);
                }
                return x;
            };
            return fold(seed, multiply, apply);
        }

        // On adding signed prefixes k and d the folded factors multiply. A negative digit inverts
        // its table factor because the vertical line for d and -d lies in Fp6. Node zero contributes
        // 1/Z. Frobenius nodes 1 and 2 have no table factor. Compilation and lifting use this same walk.
        template<typename T, typename Multiply, typename Apply>
        static std::vector<T> fold(const T &root, Multiply multiply, Apply apply) {
            std::vector<T> prefixes;
            const auto &chain = lines::schedule();
            prefixes.reserve(chain.size());
            const auto node = [&](std::size_t i) -> const T & {
                return i == 0 ? root : prefixes.at(i - lines::first_result);
            };
            for (std::size_t i = 0; i < chain.size(); ++i) {
                const auto &op = chain[i];
                const auto &left = node(op.left);
                const bool tail = op.right != 0 && op.right < lines::first_result;
                const bool inverse_left = op.left == 0;
                const bool inverse_right = op.right == 0 ? op.sign > 0 : op.sign < 0;
                const auto x = tail ? left : multiply(left, node(op.right), inverse_left, inverse_right);
                prefixes.push_back(apply(i, x));
            }
            return prefixes;
        }
    };

}    // namespace nil::crypto3::zk::snark::reductions
