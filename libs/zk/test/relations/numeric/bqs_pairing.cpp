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

#define BOOST_TEST_MODULE bqs_pairing_test
#include <boost/test/unit_test.hpp>
#include <boost/property_tree/json_parser.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <stdexcept>
#include <utility>
#include <vector>

#include <nil/crypto3/algebra/fields/field_order.hpp>
#include <nil/crypto3/zk/snark/reductions/groth16_to_bqs/pairing_check.hpp>

#include "../../systems/ppzksnark/r1cs_gg_ppzksnark/groth16_square_fixture.hpp"

namespace {
    using namespace nil::crypto3;
    using lines = zk::snark::reductions::groth16_bqs_miller_lines;
    using loop = zk::snark::reductions::groth16_bqs_miller_loop;
    using pairing_check = zk::snark::reductions::groth16_bqs_pairing_check;
    using extension = loop::extension;
    using native = loop::native;
    using sextic = loop::sextic;
    using points = lines::points;
    using fp = lines::fp;
    using fq = lines::fq;
    using fq2 = lines::fq2;
    using g1 = lines::statement::g1_type::value_type;
    using g2 = lines::statement::g2_type::value_type;
    using policy = points::policy_type;

    template<std::size_t N>
    using line_source = std::array<lines::line<fq2>, N> (*)(std::size_t);
    template<std::size_t N>
    concept can_replay_lines = requires(const native &root, line_source<N> lines_at) {
        loop::evaluate(root, lines_at, [](const native &) { });
    };
    template<std::size_t N>
    concept can_compute_miller_class = requires(line_source<N> lines_at) { loop::miller_class(lines_at); };
    static_assert(can_replay_lines<2> && !can_replay_lines<1> && !can_replay_lines<3>);
    static_assert(can_compute_miller_class<2> && !can_compute_miller_class<1> && !can_compute_miller_class<3>);

    // The proof-point layout supplies the words and checks the integer range of each coordinate.
    fp::witness_type proof_witness(const fp::system_type &prefix, const points &p, const points::proof_type &proof,
                                   std::size_t size) {
        auto w = fp::make_witness(prefix);
        p.assign(w, proof);
        BOOST_REQUIRE(prefix.is_satisfied(w));
        w.resize(size, fp::scalar_type::zero());
        return w;
    }

    // On subgroup points the native integer multiplication by p implements the twist Frobenius.
    std::vector<g2> native_nodes(g2 b) {
        std::vector<g2> nodes {b};
        for (unsigned i = 1; i <= 3; ++i) {
            algebra::curves::detail::scalar_mul_inplace(b, lines::statement::curve_type::base_field_type::modulus);
            nodes.push_back(b);
        }
        return nodes;
    }

    // Recover the unscaled line from its evaluation at P. Check the tangent derivative or chord
    // incidence independently, then advance by Crypto3's projective group law.
    g2 check_line(std::vector<g2> &nodes, lines::addition op, const g1 &p, const lines::line<fq2> &normalized) {
        const auto a = p.to_affine();
        const auto s = (a.Y * a.X.inversed()) * normalized.slope;
        const auto k = a.Y * normalized.intercept;
        const auto t = nodes.at(op.left);
        const auto q = op.sign > 0 ? nodes.at(op.right) : -nodes.at(op.right);
        const auto ta = t.to_affine(), qa = q.to_affine();
        BOOST_CHECK(s * ta.X - ta.Y == k);
        if (op.tangent()) {
            BOOST_CHECK(s * ta.Y.doubled() == ta.X.squared() * fq(3));
        } else {
            BOOST_CHECK(s * qa.X - qa.Y == k);
        }
        nodes.push_back(t + q);
        return nodes.back();
    }

    // Supply one corrupted Boolean assignment to the independent BQS evaluator and restore the original.
    void reject_flip(const fp::system_type &rows, fp::witness_type &w, std::size_t slot) {
        const auto saved = w.at(slot);
        w[slot] = fp::scalar_type::one() - saved;
        BOOST_CHECK(!rows.is_satisfied(w));
        w[slot] = saved;
    }

    // Each term in a normalized form is one nonzero coefficient of the public BQS.
    std::size_t coefficient_count(const fp::system_type &normalized) {
        std::size_t count = 0;
        for (const auto &row : normalized.constraints) {
            count += row.c.terms.size();
            for (const auto &[left, right] : row.products) {
                count += left.terms.size() + right.terms.size();
            }
        }
        return count;
    }

    // Derive normalized line coefficients from the two native points and their projective sum.
    std::vector<lines::line<fq2>> native_lines(const g1 &p, const g2 &q) {
        auto nodes = native_nodes(q);
        const auto a = p.to_affine();
        const auto iy = a.Y.inversed();
        std::vector<lines::line<fq2>> result;
        for (const auto op : lines::schedule()) {
            const auto t = nodes.at(op.left), u = op.sign > 0 ? nodes.at(op.right) : -nodes.at(op.right);
            const auto left = t.to_affine(), right = u.to_affine();
            const auto slope = op.tangent() ? fq(3) * left.X.squared() * left.Y.doubled().inversed() :
                                              (right.Y - left.Y) * (right.X - left.X).inversed();
            result.push_back({(a.X * iy) * slope, iy * (slope * left.X - left.Y)});
            nodes.push_back(t + u);
        }
        return result;
    }

    // Use the sparse Fp12 value of the line itself for the independent, unfolded Miller product.
    native line_value(const lines::line<fq2> &line) {
        return {sextic::one(), sextic(-line.slope, line.intercept, fq2::zero())};
    }

    bool same_class(const native &x, const native &y) {
        return !x.is_zero() && !y.is_zero() && x.data[0] * y.data[1] == x.data[1] * y.data[0];
    }

    // Isolate the terminal rows by supplying independent slots for the root and the folded value.
    loop terminal_inputs(fp::system_type &system) {
        loop inputs {};
        inputs.root = extension::reserve(system);
        inputs.prefixes.push_back(extension::reserve(system));
        inputs.required_witness_size = system.unknowns + 1;
        return inputs;
    }

    const native root_value(sextic({2, 3}, {5, 7}, {11, 13}), sextic::one());
    // 65 doublings, 11 signed additions, 3 extra table products and 2 lines for each G2 step.
    constexpr std::size_t folded_products = 65 + 11 + 3 + 2 * 81;
}    // namespace

BOOST_AUTO_TEST_CASE(window_table_lines_and_frobenius_tails_match_native_group_arithmetic) {
    const auto key = groth16_square_fixture::verification_key();
    const auto st = lines::statement::prepare(key, {9}, policy::finite_only);
    BOOST_REQUIRE(st);
    fp::system_type prefix;
    const auto p = points::constrain(prefix, st->proof_points);
    fp::system_type empty;
    BOOST_CHECK_THROW(lines::constrain(empty, p, *st), std::invalid_argument);
    BOOST_CHECK(empty.constraints.empty() && empty.unknowns == 0);
    std::size_t rows = 0, width = 0, nonzero = 0;
    const auto layout = lines::constrain_batches(prefix.unknowns, p, *st, [&](const auto &batch) {
        rows += batch.num_constraints();
        width = std::max(width, batch.max_products_per_constraint());
        nonzero += coefficient_count(batch.normalized());
    });
    BOOST_REQUIRE_LE(width, 2047U);
    BOOST_TEST_MESSAGE("Finite Miller-line trace: " << layout.required_witness_size - prefix.unknowns - 1
                                                    << " new bits, " << rows << " rows, widest " << width
                                                    << " products, " << nonzero << " nonzero coefficients");

    const auto proof = groth16_square_fixture::proofs().front();
    auto w = proof_witness(prefix, p, proof, layout.required_witness_size);
    layout.assign(w);
    auto variable = native_nodes(proof.g_B), fixed = native_nodes(key.delta_g2);
    const auto a = proof.g_A.to_affine();
    const auto tau = a.X * a.Y.inversed(), t2 = tau.squared(), t3 = t2 * tau;
    for (std::size_t i = 0; i < layout.steps.size(); ++i) {
        BOOST_TEST_CONTEXT("Miller line " << i) {
            const auto &step = layout.steps[i];
            const auto s = lines::read(w, step.evaluated.slope), k = lines::read(w, step.evaluated.intercept);
            const auto next = check_line(variable, lines::schedule()[i], proof.g_A, {s, k});
            check_line(fixed, lines::schedule()[i], -proof.g_C, layout.fixed_at_minus_c(w, step));
            const auto affine = next.to_affine();
            if (step.result.x[0].size) {
                const auto x = lines::read(w, step.result.x);
                const auto y = step.result.y[0].size ? lines::read(w, step.result.y) : (t3 * a.Y) * k - s * x;
                BOOST_CHECK(x == t2 * affine.X && y == t3 * affine.Y);
            }
        }
    }
    BOOST_CHECK(variable.back() == -variable[3]);
    BOOST_CHECK(fixed.back() == -fixed[3]);

    // Stream the very same public trace against the already lifted witness. Keeping one batch in memory
    // permits validating all dense rows and the negative cases on a small machine.
    std::size_t batch_index = 0;
    lines::constrain_batches(prefix.unknowns, p, *st, [&](auto &batch) {
        fp::system_type block {w.size() - 1, std::move(batch.constraints)};
        BOOST_REQUIRE(block.is_satisfied(w));
        if (batch_index == 0) {
            reject_flip(block, w, layout.tau.first);
        } else if (batch_index == 2) {
            reject_flip(block, w, layout.steps[1].result.x[0].first);    // 3B
            reject_flip(block, w, layout.steps[1].through.slope[1].first);
            reject_flip(block, w, layout.steps[1].through.intercept[0].first);
        }
        ++batch_index;
    });
    BOOST_CHECK_EQUAL(batch_index, layout.steps.size() + 1);
}

BOOST_AUTO_TEST_CASE(neutral_terms_still_require_membership_and_bind_the_evaluated_lines) {
    const auto key = groth16_square_fixture::verification_key();
    const auto st = lines::statement::prepare(key, {9}, policy::allow_identity);
    BOOST_REQUIRE(st);
    fp::system_type prefix;
    const auto p = points::constrain(prefix, st->proof_points);
    const auto discard = [](const auto &) { };
    const auto layout = lines::constrain_batches(prefix.unknowns, p, *st, discard);
    const auto proof = groth16_square_fixture::proofs().front();
    // x=1 is the first square RHS in the existing BN254 marshalling nonmember fixture.
    const auto x = fq2::one();
    const g2 bad(x, (x + lines::statement::g2_type::params_type::b).sqrt(), fq2::one());
    BOOST_REQUIRE(bad.is_well_formed() && !algebra::curves::detail::subgroup_check(bad));
    BOOST_REQUIRE(algebra::curves::detail::subgroup_check(proof.g_B));
    auto a0 = proof_witness(prefix, p, {g1::zero(), proof.g_B, proof.g_C}, layout.required_witness_size);
    auto bc0 = proof_witness(prefix, p, {proof.g_A, g2::zero(), g1::zero()}, layout.required_witness_size);
    auto finite = proof_witness(prefix, p, proof, layout.required_witness_size);
    auto nonmember = proof_witness(prefix, p, {g1::zero(), bad, proof.g_C}, layout.required_witness_size);
    layout.assign(a0);
    layout.assign(bc0);
    layout.assign(finite);
    const auto before = nonmember;
    BOOST_CHECK_THROW(layout.assign(nonmember), std::invalid_argument);
    BOOST_REQUIRE(nonmember == before);
    // An adversarial lifter drops only the four terminal x,y coefficient equations. It still fills
    // both chord incidences, the neutral-line gates, and their quotients and carries.
    auto unchecked = layout;
    auto &terminal = unchecked.steps.back().checks.equations;
    BOOST_REQUIRE_EQUAL(terminal.size(), 12U);
    for (std::size_t i = 4; i < 8; ++i) {
        terminal[i].clear();
    }
    unchecked.assign(nonmember);
    for (const auto &s : layout.steps) {
        for (auto w : {&a0, &bc0}) {
            BOOST_CHECK(lines::read(*w, s.evaluated.slope).is_zero() &&
                        lines::read(*w, s.evaluated.intercept).is_zero());
        }
        const auto at_infinity = layout.fixed_at_minus_c(bc0, s);
        BOOST_CHECK(at_infinity.slope.is_zero() && at_infinity.intercept.is_zero());
        BOOST_CHECK(lines::read(finite, s.evaluated.slope) == lines::read(finite, s.through.slope));
        BOOST_CHECK(lines::read(finite, s.evaluated.intercept) == lines::read(finite, s.through.intercept));
    }
    std::size_t i = 0;
    lines::constrain_batches(prefix.unknowns, p, *st, [&](auto &batch) {
        fp::system_type block {a0.size() - 1, std::move(batch.constraints)};
        BOOST_REQUIRE(block.is_satisfied(a0) && block.is_satisfied(bc0) && block.is_satisfied(finite));
        // The nonmember has a well-defined chain all the way to the second tail. Only the endpoint fails.
        BOOST_REQUIRE_EQUAL(block.is_satisfied(nonmember), i < layout.steps.size());
        if (i == 1) {
            reject_flip(block, a0, layout.steps[0].evaluated.slope[0].first);
        }
        ++i;
    });
}

BOOST_AUTO_TEST_CASE(folded_witness_with_delta_at_infinity_matches_the_single_pairing) {
    using curve = lines::statement::curve_type;
    const auto proof = groth16_square_fixture::proofs().front();
    const auto single = algebra::pair_reduced<curve>(proof.g_A, proof.g_B);
    BOOST_REQUIRE(single);
    // Give the synthetic key the surviving single pairing as its public target.
    auto key = groth16_square_fixture::verification_key();
    key.gamma_g2 = key.delta_g2 = g2::zero();
    key.alpha_g1_beta_g2 = single.value();
    const auto st = lines::statement::prepare(key, {9}, policy::allow_identity);
    BOOST_REQUIRE(st);
    fp::system_type prefix;
    const auto p = points::constrain(prefix, st->proof_points);
    const auto trace = lines::constrain_batches(prefix.unknowns, p, *st, [](const auto &) { });
    BOOST_CHECK(!trace.neg_c_inverse_y.size && !trace.neg_c_x_over_y.size);
    for (const auto &s : trace.steps) {
        BOOST_CHECK(s.fixed.slope.is_zero() && s.fixed.intercept.is_zero());
    }

    fp::system_type inputs {trace.required_witness_size - 1, {}}, final_batch;
    const auto root = extension::reserve(inputs);
    std::size_t batches = 0;
    const auto layout = loop::constrain_batches(inputs.unknowns, trace, root, [&](auto &batch, const auto &) {
        if (++batches == folded_products) {
            final_batch = std::move(batch);    // The last operation applies the neutral fixed line.
        }
    });
    BOOST_REQUIRE_EQUAL(batches, folded_products);
    fp::system_type terminal {layout.required_witness_size - 1, {}};
    const auto check = pairing_check::constrain(terminal, *st, layout);
    auto w = proof_witness(prefix, p, proof, layout.required_witness_size);
    trace.assign(w);
    check.assign_root(w, trace);
    const auto z = extension::representative(w, root);
    layout.assign(w, trace);
    BOOST_REQUIRE(final_batch.is_satisfied(w));

    // Checking the first doubling in the quotient detects a stray omega that final exponentiation would remove.
    const auto doubled = extension::representative(w, layout.prefixes.front()) * z.squared();
    const auto first_line = line_value(native_lines(proof.g_A, proof.g_B).front());
    BOOST_CHECK(same_class(doubled, first_line));
    const fp::integer_type m(lines::params::ate_loop_count.backend().to_cpp_int());
    const auto unfolded = extension::representative(w, layout.prefixes.back()) * z.pow(m);
    BOOST_CHECK(algebra::final_exponentiation<curve>(unfolded) == single);
    w.resize(check.required_witness_size, fp::scalar_type::zero());
    check.assign(w);
    BOOST_REQUIRE(terminal.is_satisfied(w));
}

BOOST_AUTO_TEST_CASE(folded_prefixes_and_reduced_double_pairing_on_the_five_bn254_vectors) {
    using curve = lines::statement::curve_type;
    using scalar = curve::scalar_field_type::value_type;
    boost::property_tree::ptree data;
    boost::property_tree::read_json(BN254_PAIRING_TEST_VECTORS, data);
    const auto &vectors = data.get_child("pairing_operation_test_alt_bn128_254");
    BOOST_REQUIRE_EQUAL(vectors.size(), 5U);
    for (const auto &entry : vectors) {
        // The algebra pairing fixture stores A1,B1 and A2,B2 as generator multiples in Fr[3,4,6,7].
        std::vector<scalar> scalars;
        for (const auto &f : entry.second.get_child("Fr")) {
            scalars.emplace_back(scalar::integral_type(f.second.data()));
        }
        const auto a = scalars.at(3) * g1::one(), minus_c = scalars.at(6) * g1::one();
        const auto b = scalars.at(4) * g2::one(), delta = scalars.at(7) * g2::one();
        const auto variable = native_lines(a, b), fixed = native_lines(minus_c, delta);
        const auto lines_at = [&](std::size_t i) { return std::array {variable[i], fixed[i]}; };
        const auto prefixes = loop::evaluate(root_value, lines_at, [](const native &) { });

        // Track the integer k and the unshifted Miller function M_k separately. For a negative
        // digit use an actual field inverse. Compare M_k with the folded prefix multiplied by Z^k.
        std::vector<fp::integer_type> k {1, 0, 0, 0};
        std::vector<native> miller(lines::first_result, native::one());
        for (std::size_t i = 0; i < prefixes.size(); ++i) {
            const auto op = lines::schedule()[i];
            k.emplace_back(k[op.left] + op.sign * k[op.right]);
            const auto right = op.sign > 0 ? miller[op.right] : miller[op.right].inversed();
            miller.push_back(miller[op.left] * right * line_value(variable[i]) * line_value(fixed[i]));
            const auto unfolded = prefixes[i] * root_value.pow(k.back());
            BOOST_CHECK(same_class(unfolded, miller.back()));
        }
        const fp::integer_type m(lines::params::ate_loop_count.backend().to_cpp_int());
        BOOST_REQUIRE_EQUAL(k.back(), m);
        const auto reference = algebra::double_miller_loop<curve>(
            algebra::precompute_g1<curve>(a), algebra::precompute_g2<curve>(b), algebra::precompute_g1<curve>(minus_c),
            algebra::precompute_g2<curve>(delta));
        const auto reduced = algebra::final_exponentiation<curve>(prefixes.back() * root_value.pow(m));
        BOOST_REQUIRE(reduced);
        BOOST_CHECK(reduced == algebra::final_exponentiation<curve>(reference));
        const auto h = pairing_check::target_preimage(*reduced);
        const auto chosen = pairing_check::select_root(h, lines_at);
        const auto p = algebra::fields::field_characteristic<curve::base_field_type>();
        const fp::integer_type lambda = m + p - p * p + p * p * p;
        BOOST_CHECK(same_class(chosen.pow(lambda), miller.back() * h.inversed()));
    }
}

BOOST_AUTO_TEST_CASE(folded_witness_binds_table_factors_lines_and_accumulators) {
    using curve = lines::statement::curve_type;
    const auto key = groth16_square_fixture::verification_key();
    const auto st = lines::statement::prepare(key, {9}, policy::allow_identity);
    BOOST_REQUIRE(st);
    fp::system_type prefix;
    const auto p = points::constrain(prefix, st->proof_points);
    const auto trace = lines::constrain_batches(prefix.unknowns, p, *st, [](const auto &) { });
    fp::system_type inputs {trace.required_witness_size - 1, {}};
    const auto root = extension::reserve(inputs);
    const auto proof = groth16_square_fixture::proofs().front();
    auto finite = proof_witness(prefix, p, proof, inputs.unknowns + 1);
    auto neutral = proof_witness(prefix, p, {g1::zero(), proof.g_B, proof.g_C}, inputs.unknowns + 1);
    const auto variable = native_lines(proof.g_A, proof.g_B), fixed = native_lines(-proof.g_C, key.delta_g2);
    const auto finite_root =
        pairing_check::select_root(pairing_check::target_preimage(st->pairing_target),
                                   [&](std::size_t i) { return std::array {variable[i], fixed[i]}; });
    for (auto *w : {&finite, &neutral}) {
        trace.assign(*w);
        extension::assign(*w, root, w == &finite ? finite_root : root_value);
    }
    // Derive the values before emitting any rows so both assignments can be checked in one streaming pass.
    const auto values = [&](const native &z, bool a_is_zero) {
        const lines::line<fq2> zero {fq2::zero(), fq2::zero()};
        std::vector<native> out;
        loop::evaluate(
            z, [&](std::size_t i) { return std::array {a_is_zero ? zero : variable[i], fixed[i]}; },
            [&](const native &v) { out.push_back(v); });
        return out;
    };
    const auto finite_values = values(finite_root, false), neutral_values = values(root_value, true);
    const auto &chain = lines::schedule();
    const std::size_t negative_step =
        std::find_if(chain.begin(), chain.end(), [](const auto &step) { return step.sign < 0; }) - chain.begin();
    BOOST_REQUIRE_LT(negative_step, chain.size() - 2);    // Before either Frobenius tail.
    auto lifted = finite;
    std::size_t count = 0, rows = 0, width = 0, odd_factor = 0;
    const auto layout = loop::constrain_batches(inputs.unknowns, trace, root, [&](const auto &batch, const auto &op) {
        rows += batch.num_constraints();
        width = std::max(width, batch.max_products_per_constraint());
        const auto assign = [&](auto &w, const native &value) {
            w.resize(batch.unknowns + 1, fp::scalar_type::zero());
            extension::assign(w, op.result, value);
            fp::assign(w, op.checks);
        };
        assign(finite, finite_values.at(count));
        assign(neutral, neutral_values.at(count));
        BOOST_REQUIRE(batch.is_satisfied(finite));
        // Each main-loop step emits three products. The final Frobenius step emits its two lines.
        if (count < 3 || count / 3 == negative_step || count >= folded_products - 2) {
            BOOST_REQUIRE(batch.is_satisfied(neutral));
        }
        if (count == 2) {    // The first fixed line uses the common -C evaluation multiplier.
            reject_flip(batch, finite, trace.neg_c_x_over_y.first);
        } else if (count == 5) {    // The completed 3B factor is an input to the next table addition.
            odd_factor = op.result[0].first;
        } else if (count == 6) {
            reject_flip(batch, finite, odd_factor);
            reject_flip(batch, finite, op.result[5].first);
        }
        ++count;
    });
    BOOST_REQUIRE_EQUAL(count, finite_values.size());
    BOOST_CHECK_EQUAL(layout.prefixes.size(), chain.size());
    BOOST_CHECK_EQUAL(count, folded_products);
    BOOST_CHECK_LE(width, 2047U);
    BOOST_TEST_MESSAGE("Folded Miller loop: " << layout.required_witness_size - inputs.unknowns - 1
                                              << " new bits excluding the shared root, " << rows << " rows, widest "
                                              << width << " products");
    fp::system_type terminal {layout.required_witness_size - 1, {}};
    std::size_t terminal_nonzero = 0;
    const auto check = pairing_check::constrain_batches(terminal.unknowns, *st, layout, [&](auto &batch, const auto &) {
        batch = batch.normalized();
        terminal_nonzero += coefficient_count(batch);
        fp::append(terminal, batch);
    });
    lifted.resize(check.required_witness_size, fp::scalar_type::zero());
    extension::assign(lifted, root, root_value);
    check.assign_root(lifted, trace);
    layout.assign(lifted, trace);
    BOOST_CHECK(std::equal(finite.begin(), finite.end(), lifted.begin()));
    check.assign(lifted);
    BOOST_REQUIRE(terminal.is_satisfied(lifted));
    BOOST_CHECK_LE(terminal.max_products_per_constraint(), 2047U);
    BOOST_TEST_MESSAGE("Pairing target check: " << check.required_witness_size - layout.required_witness_size
                                                << " new bits, " << terminal.num_constraints() << " rows, widest "
                                                << terminal.max_products_per_constraint() << " products, "
                                                << terminal_nonzero << " nonzero coefficients");
    const fp::integer_type m(lines::params::ate_loop_count.backend().to_cpp_int());
    const auto single = algebra::pair_reduced<curve>(-proof.g_C, key.delta_g2);
    BOOST_REQUIRE(single);
    BOOST_CHECK(algebra::final_exponentiation<curve>(extension::representative(neutral, layout.prefixes.back()) *
                                                     root_value.pow(m)) == single);
    // Choose Z with [Z]^3 = [M_3]. Cubing is inverted by (p^6 + 2)/3 in the quotient of order p^6 + 1.
    const auto m3 = line_value(variable[0]) * line_value(fixed[0]) * line_value(variable[1]) * line_value(fixed[1]);
    const fp::integer_type cube_root_exponent = (algebra::fields::field_order<sextic::field_type>() + 2) / 3;
    const auto failing_root = m3.pow(cube_root_exponent);
    const auto products = values(failing_root, false);
    const auto outside_chart =
        std::find_if(products.begin(), products.end(), [](const native &v) { return v.data[1].is_zero(); });
    BOOST_REQUIRE_EQUAL(outside_chart - products.begin(), 5);    // The sixth product completes 3B.
    extension::assign(lifted, root, failing_root);
    const auto before = lifted;
    BOOST_CHECK_THROW(layout.assign(lifted, trace), std::invalid_argument);
    BOOST_CHECK(lifted == before);
}

BOOST_AUTO_TEST_CASE(bn254_root_image_and_chart_coverage) {
    using curve = lines::statement::curve_type;
    using integer = fp::integer_type;
    const integer p = algebra::fields::field_characteristic<curve::base_field_type>();
    const integer r = algebra::fields::field_characteristic<curve::scalar_field_type>();
    const integer order = algebra::fields::field_order<sextic>() + 1, h = order / r;
    const integer m(lines::params::ate_loop_count.backend().to_cpp_int());
    const integer lambda = m + p - p * p + p * p * p;
    BOOST_CHECK_EQUAL(order, r * h);
    BOOST_CHECK_EQUAL(boost::multiprecision::gcd(lambda, order), r);
    BOOST_CHECK_EQUAL(boost::multiprecision::gcd(lambda, h), 1);
    BOOST_CHECK_EQUAL(boost::multiprecision::gcd(order - 2, r), 1);    // Fp6* intersects GT trivially.
    const integer u(lines::params::final_exponent_z.backend().to_cpp_int());
    const integer exact(lines::params::final_exponent.backend().to_cpp_int());
    const integer exponent = exact * 2 * u * (6 * u * u + 3 * u + 1);
    BOOST_CHECK_EQUAL(exact * r, algebra::fields::field_order<native>() - 1);
    BOOST_CHECK_EQUAL(boost::multiprecision::gcd(exponent, r), 1);
    BOOST_CHECK(algebra::final_exponentiation<curve>(root_value) == root_value.pow(exponent));
    const auto generator = algebra::pair_reduced<curve>(g1::one(), g2::one()).value();
    BOOST_REQUIRE(!generator.is_one() && generator.pow(r).is_one());

    // The combination and both line products at an edge have the same root exponent -k.
    // Frobenius tail nodes have exponent zero, so a tail inherits its left prefix.
    std::vector<integer> k {1, 0, 0, 0};
    std::size_t charts = 1;    // The root itself must be finite.
    for (const auto op : lines::schedule()) {
        const integer next = k.at(op.left) + op.sign * k.at(op.right);
        BOOST_REQUIRE(next % r != 0);
        k.push_back(next);
        charts += (op.right && op.right < lines::first_result) ? 2 : 3;
    }
    BOOST_CHECK_EQUAL(k.back(), m);
    integer power = 0, pk = 1;
    for (auto sign : {1, -1, 1}) {
        pk *= p;
        power += sign * pk;
        BOOST_CHECK(power % r != 0);
        ++charts;
    }
    BOOST_CHECK_EQUAL(charts, 245U);
    BOOST_CHECK(charts < r);
}

BOOST_AUTO_TEST_CASE(pairing_rows_reject_a_wrong_root_and_a_changed_public_target) {
    const auto key = groth16_square_fixture::verification_key();
    const auto proof = groth16_square_fixture::proofs().back();
    const auto variable = native_lines(proof.g_A, proof.g_B), fixed = native_lines(-proof.g_C, key.delta_g2);
    const auto lines_at = [&](std::size_t i) { return std::array {variable[i], fixed[i]}; };
    const auto st = lines::statement::prepare(key, {9}, policy::finite_only);
    BOOST_REQUIRE(st);
    const auto h = pairing_check::target_preimage(st->pairing_target);
    BOOST_REQUIRE(algebra::final_exponentiation<pairing_check::curve>(h) == st->pairing_target);
    const auto z = pairing_check::select_root(h, lines_at);
    const auto folded = loop::evaluate(z, lines_at, [](const native &) { }).back();
    for (int input : {9, 10}) {
        const auto public_input = lines::statement::prepare(key, {input}, policy::finite_only);
        BOOST_REQUIRE(public_input);
        fp::system_type rows;
        const auto inputs = terminal_inputs(rows);
        const auto check = pairing_check::constrain(rows, *public_input, inputs);
        auto w = fp::make_witness(rows);
        extension::assign(w, inputs.root, z);
        extension::assign(w, inputs.prefixes.back(), folded);
        if (input == 9) {
            check.assign(w);
            BOOST_REQUIRE(rows.is_satisfied(w));
            // [omega] has order two. Multiplying Z by it preserves Z^m (m even) but changes
            // Z^lambda (lambda odd), so even the correct folded output must fail the terminal rows.
            const native wrong = z * native(sextic::zero(), sextic::one());
            BOOST_REQUIRE(same_class(loop::evaluate(wrong, lines_at, [](const native &) { }).back(), folded));
            extension::assign(w, inputs.root, wrong);
        } else {
            BOOST_REQUIRE(public_input->pairing_target != st->pairing_target);
            BOOST_CHECK_THROW(pairing_check::select_root(check.preimage, lines_at), std::invalid_argument);
        }
        BOOST_CHECK(!rows.is_satisfied(w));
        const auto before = w;
        BOOST_CHECK_THROW(check.assign(w), std::invalid_argument);    // Recompute all the terminal auxiliaries.
        BOOST_CHECK(w == before);
    }
}

BOOST_AUTO_TEST_CASE(identity_target_and_a_second_root_after_an_exceptional_square) {
    using curve = lines::statement::curve_type;
    auto key = groth16_square_fixture::verification_key();
    key.alpha_g1_beta_g2 = native::one();
    key.gamma_g2 = key.delta_g2 = g2::zero();
    const auto st = lines::statement::prepare(key, {9}, policy::allow_identity);
    BOOST_REQUIRE(st && st->pairing_target.is_one() && st->delta_precomp.is_zero);
    fp::system_type rows;
    const auto inputs = terminal_inputs(rows);
    const auto check = pairing_check::constrain(rows, *st, inputs);
    BOOST_REQUIRE(check.preimage.is_one());
    BOOST_CHECK_EQUAL(check.products.size(), 2U);
    BOOST_TEST_MESSAGE("Identity pairing target check: " << check.required_witness_size - inputs.required_witness_size
                                                         << " new bits, " << rows.num_constraints() << " rows, widest "
                                                         << rows.max_products_per_constraint() << " products");
    const auto generator = algebra::pair_reduced<curve>(g1::one(), g2::one()).value();
    const native omega(sextic::zero(), sextic::one());
    for (const bool exceptional_square : {false, true}) {
        const auto lines_at = [&](std::size_t i) {
            const lines::line<fq2> zero {fq2::zero(), fq2::zero()};
            std::array pair {zero, zero};
            if (exceptional_square && i + 1 == lines::schedule().size()) {
                // Synthetic chart fixture: (1+omega*v)(1-omega*v/xi) has zero constant
                // coefficient because v^3=xi. Its class is [omega], whose square is the identity.
                pair[0].intercept = fq2::one();
                pair[1].intercept = -sextic::non_residue.inversed();
            }
            return pair;
        };
        const auto first = exceptional_square ? omega : native::one();
        const auto miller = loop::miller_class(lines_at);
        BOOST_REQUIRE(same_class(miller, first));
        BOOST_REQUIRE(algebra::final_exponentiation<curve>(miller) == native::one());
        const auto z = pairing_check::select_root(check.preimage, lines_at);
        BOOST_CHECK(same_class(z, first * generator));    // The first admissible root is the second candidate.
        auto w = fp::make_witness(rows);
        extension::assign(w, inputs.root, z);
        extension::assign(w, inputs.prefixes.back(), loop::evaluate(z, lines_at, [](const native &) { }).back());
        check.assign(w);
        BOOST_REQUIRE(rows.is_satisfied(w));
    }
}
