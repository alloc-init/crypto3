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

#include <nil/crypto3/algebra/pairing/detail/alt_bn128/params.hpp>
#include <nil/crypto3/multiprecision/wnaf.hpp>
#include <nil/crypto3/zk/snark/reductions/groth16_to_bqs/points.hpp>

namespace nil::crypto3::zk::snark::reductions {

    /**
     * Each G2 doubling or addition contributes a tangent or chord to the Miller loop. For the proof
     * point B, every such line costs witness bits for its slope and intercept. A width-four signed
     * window for the BN254 loop scalar 6u+2 reuses B, 3B, 5B and 7B with either sign. Three additions
     * build the table. Together with 65 doublings, 11 main-loop additions and two Frobenius additions,
     * this gives 81 lines per pairing (91 in Crypto3's native signed-bit loop). The endpoint of the
     * same trace checks that B belongs to G2.
     */
    struct groth16_bqs_miller_lines {
        using points = groth16_bqs_points;
        using statement = points::statement;
        using fp2 = points::fp2;
        using fp = points::fp;
        using fq2 = fp2::native_type;
        using fq = fq2::underlying_type;
        using word = fp::bit_range;
        using words = std::array<word, 2>;    // Real then imaginary, both read modulo p.
        using params = algebra::pairing::detail::pairing_params<statement::curve_type>;

        template<typename T>
        struct line {
            // A geometric line y=lambda*x-k evaluated at P has s=lambda*Px/Py and h=k/Py.
            // These normalized coefficients represent 1 + omega*(-s + h*v), with v=omega².
            T slope, intercept;
        };
        template<typename T>
        struct affine {
            T x, y;
        };

        // Node 0 is the input B. Nodes 1..3 are its twist Frobenius images. Step i produces node 4+i.
        static constexpr std::size_t first_result = 4;
        struct addition {
            std::size_t left, right;
            int sign;    // Add sign*right to left. A repeated node denotes a tangent.

            bool tangent() const {
                return left == right;
            }
        };

        // Table lines 0..3 produce 2B, 3B, 5B, 7B. Line 0 is also the first main-loop doubling.
        // The remaining main-loop steps end at [6u+2]B, followed by +psi(B) and -psi²(B).
        static const std::vector<addition> &schedule() {
            static const auto steps = [] {
                std::vector<addition> result;
                const auto add = [&](std::size_t left, std::size_t right, int sign = 1) {
                    result.push_back({left, right, sign});
                    return first_result + result.size() - 1;
                };
                const auto twice = add(0, 0);
                std::array<std::size_t, 4> odd {0};
                for (std::size_t i = 1; i < odd.size(); ++i) {
                    odd[i] = add(odd[i - 1], twice);
                }
                // Crypto3's wNAF parameter 3 selects signed odd digits of magnitude at most 7.
                const auto digits = boost::multiprecision::find_wnaf(3, params::ate_loop_count);
                auto top = std::find_if(digits.rbegin(), digits.rend(), [](long d) { return d != 0; });
                // The leading digits are 1,0. The shared doubling has already produced their prefix 2B.
                auto current = twice;
                for (auto it = top + 2; it != digits.rend(); ++it) {
                    current = add(current, current);
                    if (*it) {
                        const auto magnitude = *it < 0 ? -*it : *it;
                        current = add(current, odd[magnitude / 2], *it < 0 ? -1 : 1);
                    }
                }
                current = add(current, 1);
                add(current, 2, -1);
                return result;
            }();
            return steps;
        }

        struct step {
            // Through the scaled twist point, k is divided by D=tau³*Ay. Evaluated is neutral for an
            // infinite A or B. The finite-only path reuses the same slots for both lines.
            line<words> through, evaluated;
            affine<words> result;    // Recover an absent y from the line. The last result is -psi³(B).
            line<fq2> fixed;         // Unscaled public delta line. (0,0) denotes the neutral factor.
            fp::modular_operation checks;
        };

        struct inputs {
            word ax, ay, cx, cy;
            affine<words> b;
            word a_identity, b_identity, c_identity;    // Empty on the public finite-only path.
        } proof;
        word tau, tau2, tau3, line_denominator;          // tau=Ax/Ay, D=tau³*Ay.
        word active, neg_c_x_over_y, neg_c_inverse_y;    // Variable-pair selector and fixed-line normalizers.
        affine<words> scaled_b;
        fp::modular_operation setup;
        std::vector<step> steps;
        std::size_t required_witness_size = 0;

        // Emit one setup batch followed by one batch per distinct line. All indices are absolute.
        // Consumers can process the dense rows one batch at a time while retaining the compact witness layout.
        template<typename Consume>
        static groth16_bqs_miller_lines constrain_batches(std::size_t unknowns, const points &input,
                                                          const statement &st, Consume consume,
                                                          fp::modular_output output = fp::modular_output::expanded) {
            if (input.policy != st.proof_points || unknowns < input.required_witness_size - 1) {
                throw std::invalid_argument("incompatible proof-point layout for Miller lines");
            }
            fp::system_type rows {unknowns, {}};
            const auto flush = [&] {
                const auto next = rows.unknowns;
                consume(rows);
                rows = {next, {}};
            };
            groth16_bqs_miller_lines trace {};
            const bool finite = input.policy == points::policy_type::finite_only;
            const auto flag = [&](std::size_t i) { return finite ? word {} : word {i, 1}; };
            trace.proof = {input.a.x.bits,
                           input.a.y.bits,
                           input.c.x.bits,
                           input.c.y.bits,
                           {{input.b.x.real.bits, input.b.x.imag.bits}, {input.b.y.real.bits, input.b.y.imag.bits}},
                           flag(input.a.identity),
                           flag(input.b.identity),
                           flag(input.c.identity)};
            trace.constrain_setup(rows, st.delta_precomp.is_zero, output);
            flush();

            const auto &chain = schedule();
            std::vector<bool> needs_y(first_result + chain.size());
            for (const auto &op : chain) {
                if (op.tangent()) {
                    needs_y[op.left] = true;    // Only a tangent multiplies y by an unknown slope.
                }
            }
            std::vector<affine<fq2>> delta;
            if (!st.delta_precomp.is_zero) {
                delta = initial_points({st.delta_precomp.QX, st.delta_precomp.QY});
            }
            trace.steps.reserve(chain.size());
            for (std::size_t i = 0; i < chain.size(); ++i) {
                auto &s = trace.steps.emplace_back();
                s.fixed = {fq2::zero(), fq2::zero()};
                if (!delta.empty()) {
                    const auto [l, next] = native_step(delta, chain[i]);
                    s.fixed = l;
                    delta.push_back(next);
                }
                s.through = {reserve(rows), reserve(rows)};
                s.evaluated = finite ? s.through : line<words> {reserve(rows), reserve(rows)};
                const bool last = i + 1 == chain.size();
                if (!last) {
                    s.result.x = reserve(rows);
                    if (needs_y[first_result + i]) {
                        s.result.y = reserve(rows);
                    }
                }
                trace.constrain_step(rows, s, chain[i], last, output);
                flush();
            }
            trace.required_witness_size = rows.unknowns + 1;
            return trace;
        }

        // Append the complete trace atomically to an ordinary public BQS.
        static groth16_bqs_miller_lines constrain(fp::system_type &system, const points &input, const statement &st) {
            fp::system_type rows {system.unknowns, {}};
            auto trace = constrain_batches(system.unknowns, input, st, [&](auto &batch) { fp::append(rows, batch); });
            fp::append(system, rows);
            return trace;
        }

        // Lift from the checked proof coordinates. Publish the trace only after the endpoint and all carries check.
        void assign(fp::witness_type &destination) const {
            if (destination.size() < required_witness_size || tau.first >= required_witness_size) {
                throw std::out_of_range("BQS witness too short for Miller lines");
            }
            if (destination.empty() || !destination[0].is_one()) {
                throw std::invalid_argument("expected constant one in BQS witness");
            }
            const auto &chain = schedule();
            if (steps.size() != chain.size()) {
                throw std::invalid_argument("unexpected Miller line count");
            }
            fp::witness_type w(destination.begin(), destination.begin() + tau.first);
            w.resize(required_witness_size, fp::scalar_type::zero());
            const bool a0 = !read(w, proof.a_identity).is_zero(), b0 = !read(w, proof.b_identity).is_zero();
            const auto ax = a0 ? fq::one() : read(w, proof.ax);
            const auto ay = a0 ? fq::one() : read(w, proof.ay);
            if (ax.is_zero() || ay.is_zero()) {
                throw std::invalid_argument("zero finite G1 line normalizer");
            }
            const auto t = ax * ay.inversed(), t2 = t.squared(), t3 = t * t2, denom = t2 * ax;
            write(w, tau, t);
            write(w, tau2, t2);
            write(w, tau3, t3);
            write(w, line_denominator, denom);
            if (active != one) {
                active.write(w, !a0 && !b0 ? 1 : 0);
            }
            if (neg_c_inverse_y.size) {
                const auto cy = read(w, proof.cy);
                const bool c0 = !read(w, proof.c_identity).is_zero();
                if (!c0 && cy.is_zero()) {
                    throw std::invalid_argument("zero finite G1 line normalizer");
                }
                const auto inv = c0 ? fq::zero() : -cy.inversed();
                write(w, neg_c_inverse_y, inv);
                write(w, neg_c_x_over_y, inv * read(w, proof.cx));
            }
            const auto generator = statement::g2_type::value_type::one().to_affine();
            const affine<fq2> b {t2 * (b0 ? generator.X : read(w, proof.b.x)),
                                 t3 * (b0 ? generator.Y : read(w, proof.b.y))};
            write(w, scaled_b.x, b.x);
            write(w, scaled_b.y, b.y);
            fp::assign(w, setup);

            auto nodes = initial_points(b);
            const auto inv_d = denom.inversed();
            for (std::size_t i = 0; i < steps.size(); ++i) {
                const auto [l, next] = native_step(nodes, chain[i]);
                const auto &s = steps[i];
                const auto k = inv_d * l.intercept;
                write(w, s.through.slope, l.slope);
                write(w, s.through.intercept, k);
                if (active != one) {
                    write(w, s.evaluated.slope, a0 || b0 ? fq2::zero() : l.slope);
                    write(w, s.evaluated.intercept, a0 || b0 ? fq2::zero() : k);
                }
                if (s.result.x[0].size) {
                    write(w, s.result.x, next.x);
                }
                if (s.result.y[0].size) {
                    write(w, s.result.y, next.y);
                }
                nodes.push_back(next);
                fp::assign(w, s.checks);
            }
            std::copy(w.begin() + tau.first, w.end(), destination.begin() + tau.first);
        }

        // Fixed coefficients are public; both proof-dependent multipliers are shared by all delta lines.
        line<fq2> fixed_at_minus_c(const fp::witness_type &w, const step &s) const {
            return {read(w, neg_c_x_over_y) * s.fixed.slope, read(w, neg_c_inverse_y) * s.fixed.intercept};
        }

        // Read the two normalized lines for this step at A and -C, in Miller multiplication order.
        std::array<line<fq2>, 2> evaluated_lines(const fp::witness_type &w, std::size_t i) const {
            const auto &s = steps.at(i);
            return {{{read(w, s.evaluated.slope), read(w, s.evaluated.intercept)}, fixed_at_minus_c(w, s)}};
        }

        // Decode a two-word internal Fp2 value, reducing both representatives modulo p.
        static fq2 read(const fp::witness_type &w, const words &x) {
            return {read(w, x[0]), read(w, x[1])};
        }

    private:
        using equations = std::vector<fp::modular_equation>;
        using pair_equations = std::array<fp::modular_equation, 2>;
        static constexpr word one {0, 1};

        static words reserve(fp::system_type &rows) {
            return {fp::reserve_word(rows), fp::reserve_word(rows)};
        }

        static fq read(const fp::witness_type &w, word x) {
            using integral = fq::integral_type;
            using backend = integral::backend_type::cpp_int_type;
            integral value;
            value.backend().from_cpp_int(backend(x.read(w).backend()));
            return fq(value);
        }

        static void write(fp::witness_type &w, word x, const fq &v) {
            x.write(w, fp2::as_integer(v));
        }

        static void write(fp::witness_type &w, const words &x, const fq2 &v) {
            write(w, x[0], v.data[0]);
            write(w, x[1], v.data[1]);
        }

        // The twist Frobenius acts by conjugation followed by the native twist constants.
        static std::vector<affine<fq2>> initial_points(affine<fq2> b) {
            std::vector<affine<fq2>> nodes {b};
            for (unsigned j = 1; j <= 3; ++j) {
                b = {b.x.Frobenius_map(1) * params::TWIST_MUL_BY_Q_X, b.y.Frobenius_map(1) * params::TWIST_MUL_BY_Q_Y};
                nodes.push_back(b);
            }
            return nodes;
        }

        // In the caller's coordinate system, the line is y=s*x-k and the reflected third point has y'=k-s*x'.
        static std::pair<line<fq2>, affine<fq2>> native_step(const std::vector<affine<fq2>> &nodes, addition op) {
            const auto &[x, y] = nodes[op.left];
            const auto &[qx, qy] = nodes[op.right];
            const auto den = op.tangent() ? y.doubled() : qx - x;
            if (den.is_zero()) {
                throw std::invalid_argument("exceptional affine Miller line");
            }
            const auto num = op.tangent() ? fq(3) * x.squared() : (op.sign > 0 ? qy : -qy) - y;
            const auto s = num * den.inversed(), k = s * x - y, nx = s.squared() - x - qx;
            return {{s, k}, {nx, k - s * nx}};
        }

        // A public Fp2 multiple of two words, optionally conjugated. Frobenius images need no slots.
        struct operand {
            words bits;
            fq2 scale;
            bool conjugate;
            operand(words bits, fq2 scale = fq2::one(), bool conjugate = false) :
                bits(bits), scale(scale), conjugate(conjugate) {
            }
            operand(word real) : operand(words {real, {}}) {
            }
        };

        // Expand sign*left*right in the native (1,i) basis into two base-field congruences.
        static void term(pair_equations &out, int sign, const operand &left, const operand &right = one) {
            const auto c = left.scale * right.scale;
            const std::array<fq2, 3> basis {c, fq2(-c.data[1], c.data[0]), -c};
            for (std::size_t i = 0; i < 2; ++i) {
                for (std::size_t j = 0; j < 2; ++j) {
                    if (!left.bits[i].size || !right.bits[j].size) {
                        continue;
                    }
                    const auto &weight = basis[i + j];
                    const int multiplier = ((i && left.conjugate) != (j && right.conjugate)) ? -sign : sign;
                    for (std::size_t k = 0; k < 2; ++k) {
                        if (!weight.data[k].is_zero()) {
                            out[k].push_back(
                                {multiplier * fp2::as_integer(weight.data[k]), left.bits[i], right.bits[j]});
                        }
                    }
                }
            }
        }

        static void append(equations &checks, pair_equations pair) {
            for (auto &eq : pair) {
                checks.push_back(std::move(eq));
            }
        }

        // tau=(Ax/Ay), D=tau²*Ax=tau³*Ay. A finite G1 point with x=0 would have order three,
        // and one with y=0 order two. G1 has prime order r>3, so both divisors are nonzero.
        void constrain_setup(fp::system_type &rows, bool delta_zero, fp::modular_output output) {
            tau = fp::reserve_word(rows);
            tau2 = fp::reserve_word(rows);
            tau3 = fp::reserve_word(rows);
            line_denominator = fp::reserve_word(rows);
            const auto a0 = proof.a_identity, b0 = proof.b_identity, c0 = proof.c_identity;
            equations eq {{{1, tau, proof.ay}, {1, tau, a0}, {-1, proof.ax}, {-1, a0}},
                          {{1, tau, tau}, {-1, tau2}},
                          {{1, tau, tau2}, {-1, tau3}},
                          {{1, tau2, proof.ax}, {1, tau2, a0}, {-1, line_denominator}}};
            // Infinity has all-zero proof coordinates. Use scale one for an infinite A, and trace
            // the generator in place of an infinite B. An infinite A still checks the actual finite B.
            active = one;
            if (a0.size) {
                active = fp::reserve_bits(rows, 1);
                eq.push_back({{1, a0, b0}, {-1, a0}, {-1, b0}, {1}, {-1, active}});
            }
            if (!delta_zero) {
                neg_c_inverse_y = fp::reserve_word(rows);
                neg_c_x_over_y = fp::reserve_word(rows);
                eq.push_back({{1, neg_c_inverse_y, proof.cy}, {1, neg_c_inverse_y, c0}, {1}, {-1, c0}});
                eq.push_back({{1, neg_c_inverse_y, proof.cx}, {-1, neg_c_x_over_y}});
            }
            const auto gen = statement::g2_type::value_type::one().to_affine();
            const auto scale = [&](word t, const words &original, const fq2 &substitute) {
                const auto out = reserve(rows);
                pair_equations check;
                term(check, 1, t, original);
                term(check, 1, t, operand(words {b0, {}}, substitute));
                term(check, -1, out);
                append(eq, std::move(check));
                return out;
            };
            scaled_b = {scale(tau2, proof.b.x, gen.X), scale(tau3, proof.b.y, gen.Y)};
            setup = fp::constrain_modular(rows, std::move(eq), 0, output);
        }

        struct point_expression {
            operand x, y;
            const line<words> *reflected = nullptr;
        };

        point_expression node(std::size_t index) const {
            if (index < first_result) {
                // Acting on the two unit coefficients gives the x and y multipliers for each Frobenius power.
                static const auto factors = initial_points({fq2::one(), fq2::one()});
                return {{scaled_b.x, factors[index].x, bool(index % 2)},
                        {scaled_b.y, factors[index].y, bool(index % 2)}};
            }
            const auto &s = steps[index - first_result];
            return {s.result.x, s.result.y, s.result.y[0].size ? nullptr : &s.through};
        }

        // A y used only linearly can be read as D*k_prev - s_prev*x, using the previous line.
        void add_y(pair_equations &eq, int sign, const point_expression &p) const {
            if (p.reflected) {
                term(eq, sign, line_denominator, p.reflected->intercept);
                term(eq, -sign, p.reflected->slope, p.x);
            } else {
                term(eq, sign, p.y);
            }
        }

        // In scaled coordinates the line is Y=s*X-D*k. Bind its incidence and tangent or chord slope,
        // then reflect the third intersection to obtain the next point.
        void constrain_step(fp::system_type &rows, step &s, addition op, bool last, fp::modular_output output) const {
            const auto p = node(op.left), q = node(op.right);
            const auto next = last ? node(3) : point_expression {s.result.x, s.result.y};
            const auto &l = s.through;
            equations checks;
            const auto incident = [&](const point_expression &point, int sign) {
                pair_equations eq;
                term(eq, 1, l.slope, point.x);
                add_y(eq, -sign, point);
                term(eq, -1, line_denominator, l.intercept);
                append(checks, std::move(eq));
            };
            incident(p, 1);
            // For this public schedule every finite chord has distinct x coordinates on the full twist.
            // The schedule test checks the norms of each sum and difference against r*(2p-r), including the tails.
            if (op.tangent()) {
                pair_equations eq;
                term(eq, 2, l.slope, p.y);
                term(eq, -3, p.x, p.x);
                append(checks, std::move(eq));
            } else {
                incident(q, op.sign);
            }
            pair_equations x;
            term(x, 1, l.slope, l.slope);
            term(x, op.tangent() ? -2 : -1, p.x);
            if (!op.tangent()) {
                term(x, -1, q.x);
            }
            term(x, -1, next.x);
            append(checks, std::move(x));
            if (last || s.result.y[0].size) {
                // The last result must be -psi³(B). For F=m+psi-psi²+psi³, F(p)=0 mod r and
                // gcd(norm(F), r*(2p-r))=r. Thus F kills G2 (where psi=[p]) and every point
                // in its kernel has order dividing r. The schedule test verifies both identities.
                pair_equations y;
                term(y, 1, l.slope, next.x);
                term(y, last ? -1 : 1, next.y);
                term(y, -1, line_denominator, l.intercept);
                append(checks, std::move(y));
            }
            if (active != one) {
                const auto gate = [&](const words &out, const words &in) {
                    pair_equations eq;
                    term(eq, 1, active, in);
                    term(eq, -1, out);
                    append(checks, std::move(eq));
                };
                gate(s.evaluated.slope, l.slope);
                gate(s.evaluated.intercept, l.intercept);
            }
            s.checks = fp::constrain_modular(rows, std::move(checks), 0, output);
        }
    };
}    // namespace nil::crypto3::zk::snark::reductions
