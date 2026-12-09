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

#define BOOST_TEST_MODULE groth16_bqs_test
#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <cstdint>

#include <nil/crypto3/algebra/curves/params/wnaf/alt_bn128.hpp>
#include <nil/crypto3/zk/snark/reductions/groth16_to_bqs.hpp>
#include <nil/crypto3/zk/snark/systems/ppzksnark/r1cs_gg_ppzksnark.hpp>

#include "groth16_square_fixture.hpp"

namespace {
    using reduction = nil::crypto3::zk::snark::reductions::groth16_to_bqs;
    using native = nil::crypto3::zk::snark::r1cs_gg_ppzksnark<reduction::statement_type::curve_type>;
    using policy = reduction::policy_type;
    using scalar = reduction::fp::scalar_type;

    // The independent row evaluator must catch a single altered Boolean slot.
    void reject_flip(const reduction::system_type &rows, reduction::witness_type &w, std::size_t slot) {
        const auto bit = w.at(slot);
        w[slot] = scalar::one() - bit;
        BOOST_CHECK(!rows.is_satisfied(w));
        w[slot] = bit;
    }

    template<typename Check>
    void check_batches(const reduction::compiled_statement &compiled, Check check) {
        constexpr const char *names[] = {"proof points", "Miller lines", "folded loop", "pairing target", "padding"};
        for (auto part : {reduction::proof_points, reduction::miller_lines, reduction::folded_loop,
                          reduction::pairing_target, reduction::padding}) {
            const auto &shape = compiled.stages()[part];
            std::size_t count = 0, width = 0;
            std::uint64_t nonzero = 0;
            for (std::size_t i = 0; i < shape.batches; ++i) {
                const auto rows = compiled.batch(part, i);
                BOOST_REQUIRE_EQUAL(rows.num_variables(), compiled.num_variables());
                count += rows.num_constraints();
                width = std::max(width, rows.max_products_per_constraint());
                nonzero += rows.num_stored_coefficients();
                check(part, i, rows);
            }
            BOOST_CHECK_EQUAL(count, shape.rows);
            BOOST_CHECK_EQUAL(width, shape.widest_row);
            BOOST_TEST_MESSAGE(names[part] << ": " << shape.unknowns << " bits, " << count << " rows, " << width
                                           << " widest, " << nonzero << " nonzero coefficients");
        }
    }
}    // namespace

BOOST_AUTO_TEST_CASE(two_prover_outputs_share_every_public_row) {
    const auto key = groth16_square_fixture::verification_key();
    const auto compiled = reduction::compile(key, {9}, policy::finite_only);
    const auto repeat = reduction::compile(key, {9}, policy::finite_only);
    BOOST_REQUIRE(compiled && repeat);
    BOOST_REQUIRE(compiled->stages() == repeat->stages());
    BOOST_CHECK_EQUAL(compiled->num_variables(), 605407U);
    BOOST_CHECK_EQUAL(compiled->logical_rows(), 2706U);
    BOOST_CHECK_EQUAL(compiled->num_constraints(), 2706U);
    BOOST_CHECK_EQUAL(compiled->max_products_per_constraint(), 2032U);

    const auto proofs = groth16_square_fixture::proofs();
    auto first = reduction::lift(*compiled, proofs[0]);
    const auto second = reduction::lift(*compiled, proofs[1]);
    BOOST_REQUIRE(first != second && first.front().is_one() && second.front().is_one());
    for (std::size_t i = 0; i < proofs.size(); ++i) {
        const auto decoded = reduction::decode(*compiled, i == 0 ? first : second);
        BOOST_REQUIRE(decoded == proofs[i]);
        BOOST_REQUIRE(native::verify(key, {9}, decoded));
    }
    const auto &layout = compiled->layout();
    BOOST_CHECK(!compiled->is_satisfied({}));
    {
        auto malformed = first;
        layout.points.a.x.bits.write(
            malformed, reduction::fp::integer_type(reduction::lines_type::fq::modulus.backend().to_cpp_int()));
        BOOST_CHECK_THROW(reduction::decode(*compiled, malformed), std::invalid_argument);
        malformed = first;
        malformed[layout.points.b.identity] = scalar::one();
        BOOST_CHECK_THROW(reduction::decode(*compiled, malformed), std::invalid_argument);
    }
    check_batches(*compiled, [&](auto part, std::size_t i, const auto &rows) {
        BOOST_REQUIRE(rows == repeat->batch(part, i));
        BOOST_REQUIRE(rows.is_satisfied(first));
        BOOST_REQUIRE(rows.is_satisfied(second));
        if (part == reduction::proof_points) {
            reject_flip(rows, first, layout.points.a.x.bits.first);
            reject_flip(rows, first, 0);
        } else if (part == reduction::miller_lines && i == 0) {
            reject_flip(rows, first, layout.lines.tau.first);
        } else if (part == reduction::pairing_target && i + 1 == layout.target.products.size()) {
            reject_flip(rows, first, layout.target.products.back().checks.groups.back().carry.first);
        }
    });
    BOOST_CHECK(!reduction::compile(key, {}));
    const auto changed = reduction::compile(key, {10}, policy::finite_only);
    BOOST_REQUIRE(changed);
    BOOST_CHECK(!native::verify(key, {10}, proofs[0]));
    BOOST_CHECK_THROW(reduction::lift(*changed, proofs[0]), std::invalid_argument);
    first.resize(changed->num_variables() + 1, scalar::zero());
    BOOST_CHECK(!changed->batch(reduction::pairing_target, 0).is_satisfied(first));
}

BOOST_AUTO_TEST_CASE(native_identity_policy_and_public_neutral_terms) {
    using g1 = reduction::statement_type::g1_type::value_type;
    using g2 = reduction::statement_type::g2_type::value_type;
    auto key = groth16_square_fixture::verification_key();
    const auto ordinary = reduction::compile(key, {9});
    BOOST_REQUIRE(ordinary);
    BOOST_CHECK_EQUAL(ordinary->num_variables(), 690623U);
    BOOST_CHECK_EQUAL(ordinary->logical_rows(), 3030U);
    BOOST_CHECK_EQUAL(ordinary->num_constraints(), 3036U);
    const auto proof = groth16_square_fixture::proofs().front();
    const auto honest = reduction::lift(*ordinary, proof);
    BOOST_CHECK(reduction::decode(*ordinary, honest) == proof);
    const auto pad = ordinary->batch(reduction::padding, 0);
    BOOST_CHECK_EQUAL(pad.num_constraints(), 6U);
    BOOST_CHECK_EQUAL(pad.max_products_per_constraint(), 1U);
    BOOST_CHECK_EQUAL(pad.num_stored_coefficients(), 0U);
    BOOST_CHECK(pad.is_satisfied(honest));

    // Synthetic verification key for the all-identity proof. Both native pairings are neutral.
    key.gamma_g2 = key.delta_g2 = g2::zero();
    key.alpha_g1_beta_g2 = reduction::statement_type::gt_value_type::one();
    const reduction::proof_type neutral {g1::zero(), g2::zero(), g1::zero()};
    const auto compiled = reduction::compile(key, {9});
    BOOST_REQUIRE(compiled);
    BOOST_CHECK_EQUAL(compiled->num_variables(), 687845U);
    BOOST_CHECK_EQUAL(compiled->logical_rows(), 3021U);
    BOOST_CHECK_EQUAL(compiled->num_constraints(), 3025U);
    const auto w = reduction::lift(*compiled, neutral);
    BOOST_REQUIRE(reduction::decode(*compiled, w) == neutral);
    BOOST_REQUIRE(native::verify(key, {9}, neutral));
    check_batches(*compiled, [&](auto, auto, const auto &rows) { BOOST_REQUIRE(rows.is_satisfied(w)); });
    const auto finite = reduction::compile(key, {9}, policy::finite_only);
    BOOST_REQUIRE(finite);
    BOOST_CHECK_THROW(reduction::lift(*finite, neutral), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(public_delta_and_target_can_be_neutral_independently) {
    using g1 = reduction::statement_type::g1_type::value_type;
    using g2 = reduction::statement_type::g2_type::value_type;
    for (auto delta_is_zero : {false, true}) {
        auto key = groth16_square_fixture::verification_key();
        reduction::proof_type proof {g1::one(), key.delta_g2, g1::one()};
        if (delta_is_zero) {
            // Move e(C,delta) into the public target. The remaining e(V,gamma) is still active.
            proof = groth16_square_fixture::proofs().front();
            key.alpha_g1_beta_g2 *=
                nil::crypto3::algebra::pair_reduced<reduction::statement_type::curve_type>(proof.g_C, key.delta_g2)
                    .value();
            key.delta_g2 = g2::zero();
        } else {
            // With A = C and B = delta both finite Miller terms contribute and cancel.
            key.gamma_g2 = g2::zero();
            key.alpha_g1_beta_g2 = reduction::statement_type::gt_value_type::one();
        }
        const auto compiled = reduction::compile(key, {9}, policy::finite_only);
        BOOST_REQUIRE(compiled);
        const auto w = reduction::lift(*compiled, proof);
        BOOST_REQUIRE(native::verify(key, {9}, reduction::decode(*compiled, w)));
        const auto &stage = compiled->stages()[reduction::pairing_target];
        BOOST_CHECK_EQUAL(stage.rows, delta_is_zero ? 21U : 14U);
        for (std::size_t i = 0; i < stage.batches; ++i) {
            BOOST_REQUIRE(compiled->batch(reduction::pairing_target, i).is_satisfied(w));
        }
        BOOST_TEST_MESSAGE("Finite policy, delta zero=" << delta_is_zero << ": N=" << compiled->num_variables()
                                                        << ", rows=" << compiled->logical_rows()
                                                        << ", padded=" << compiled->num_constraints()
                                                        << ", widest=" << compiled->max_products_per_constraint());
    }
}
