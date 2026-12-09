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

#include <algorithm>
#include <cstddef>
#include <stdexcept>
#include <utility>
#include <vector>

#include <nil/crypto3/algebra/fields/field_order.hpp>
#include <nil/crypto3/zk/snark/reductions/groth16_to_bqs/miller_lines.hpp>

#include "../../systems/ppzksnark/r1cs_gg_ppzksnark/groth16_square_fixture.hpp"

namespace {
    using namespace nil::crypto3;
    using lines = zk::snark::reductions::groth16_bqs_miller_lines;
    using points = lines::points;
    using fp = lines::fp;
    using fq = lines::fq;
    using fq2 = lines::fq2;
    using g1 = lines::statement::g1_type::value_type;
    using g2 = lines::statement::g2_type::value_type;
    using policy = points::policy_type;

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
        for (const auto &row : batch.normalized().constraints) {
            nonzero += row.c.terms.size();
            for (const auto &[left, right] : row.products) {
                nonzero += left.terms.size() + right.terms.size();
            }
        }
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
    auto key = groth16_square_fixture::verification_key();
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

    key.delta_g2 = g2::zero();
    const auto neutral_st = lines::statement::prepare(key, {9}, policy::allow_identity);
    BOOST_REQUIRE(neutral_st);
    const auto neutral = lines::constrain_batches(prefix.unknowns, p, *neutral_st, discard);
    BOOST_CHECK(!neutral.neg_c_inverse_y.size && !neutral.neg_c_x_over_y.size);
    for (const auto &s : neutral.steps) {
        BOOST_CHECK(s.fixed.slope.is_zero() && s.fixed.intercept.is_zero());
    }
}
