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

#define BOOST_TEST_MODULE groth16_bqs_statement_test
#include <boost/test/unit_test.hpp>
#include <boost/random/random_device.hpp>
#include <boost/random/uniform_int_distribution.hpp>

#include <array>
#include <vector>

#include <nil/crypto3/algebra/curves/params/multiexp/alt_bn128.hpp>
#include <nil/crypto3/algebra/curves/params/wnaf/alt_bn128.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/alt_bn128.hpp>
#include <nil/crypto3/zk/snark/reductions/groth16_to_bqs/statement.hpp>
#include <nil/crypto3/zk/snark/systems/ppzksnark/r1cs_gg_ppzksnark.hpp>

#include "groth16_square_fixture.hpp"

namespace {
    using namespace nil::crypto3;
    using statement = zk::snark::reductions::groth16_bqs_statement;
    using curve = statement::curve_type;
    using g1 = statement::g1_type::value_type;
    using g2 = statement::g2_type::value_type;
    using gt = statement::gt_value_type;
    using snark_type = zk::snark::r1cs_gg_ppzksnark<curve>;

    bool folded_verifies(const statement &prepared, const snark_type::proof_type &proof) {
        const auto miller = algebra::double_miller_loop<curve>(
            algebra::precompute_g1<curve>(proof.g_A), algebra::precompute_g2<curve>(proof.g_B),
            algebra::precompute_g1<curve>(-proof.g_C), prepared.delta_precomp);
        return algebra::final_exponentiation<curve>(miller) == prepared.pairing_target;
    }

    statement::verification_key_type simple_key() {
        return {gt::one(), g2::one(), -g2::one(), {g1::one(), std::vector<g1> {g1::one()}}};
    }
}    // namespace

BOOST_AUTO_TEST_CASE(folded_equation_matches_strong_verification_on_two_prover_outputs) {
    using var = nil::crypto3::math::linear_variable<curve::scalar_field_type>;
    snark_type::constraint_system_type circuit;
    circuit.primary_input_size = 1;
    circuit.auxiliary_input_size = 1;
    circuit.add_constraint({var(2), var(2), var(1)});
    const statement::primary_input_type inputs {9};
    const snark_type::auxiliary_input_type witness {3};
    BOOST_REQUIRE(circuit.is_valid());
    BOOST_REQUIRE(circuit.is_satisfied(inputs, witness));
    using generator = nil::crypto3::zk::snark::r1cs_gg_ppzksnark_generator<curve>;
    using distribution = boost::random::uniform_int_distribution<curve::scalar_field_type::integral_type>;
    const auto [pk, vk] =
        generator::process<snark_type::keypair_type, distribution, boost::random::random_device>(circuit);
    const auto prepared = statement::prepare(vk, inputs);
    const auto changed = statement::prepare(vk, {10});
    BOOST_REQUIRE(prepared);
    BOOST_REQUIRE(changed);
    BOOST_CHECK(prepared->proof_points == statement::proof_point_policy::allow_identity);
    BOOST_CHECK(prepared->accumulated_input == vk.gamma_ABC_g1.first + vk.gamma_ABC_g1.rest.values[0] * inputs[0]);
    BOOST_CHECK(changed->accumulated_input != prepared->accumulated_input);
    BOOST_CHECK(changed->pairing_target != prepared->pairing_target);
    BOOST_CHECK(!statement::prepare(vk, {}));
    BOOST_CHECK(!statement::prepare(vk, {9, 0}));
    const std::array proofs {snark_type::prove(pk, inputs, witness), snark_type::prove(pk, inputs, witness)};
    BOOST_CHECK(proofs[0] != proofs[1]);
    for (const auto &proof : proofs) {
        BOOST_CHECK(snark_type::verify(vk, inputs, proof));
        BOOST_CHECK(folded_verifies(*prepared, proof));
        BOOST_CHECK(!snark_type::verify(vk, {10}, proof));
        BOOST_CHECK(!folded_verifies(*changed, proof));
        BOOST_CHECK(!snark_type::verify(vk, {}, proof));
        BOOST_CHECK(!snark_type::verify(vk, {9, 0}, proof));
    }
}

BOOST_AUTO_TEST_CASE(sparse_coefficients_follow_their_public_input_indices) {
    auto key = simple_key();
    auto &bases = key.gamma_ABC_g1.rest;
    bases.domain_size_ = 4;
    bases.indices = {1, 3};
    bases.values = {g1::one(), -g1::one()};
    const auto prepared = statement::prepare(key, {19, 7, 29, 3});
    BOOST_REQUIRE(prepared);
    BOOST_CHECK(prepared->accumulated_input == g1::one() * 5);
    bases.indices = {1, 1};
    BOOST_CHECK(!statement::prepare(key, {0, 0, 0, 0}));
    bases.indices = {3, 1};
    BOOST_CHECK(!statement::prepare(key, {0, 0, 0, 0}));
    bases.indices = {1, 4};
    BOOST_CHECK(!statement::prepare(key, {0, 0, 0, 0}));
    bases.indices = {1};
    BOOST_CHECK(!statement::prepare(key, {0, 0, 0, 0}));
}

BOOST_AUTO_TEST_CASE(native_verifier_accepts_partially_accumulated_input_coefficients) {
    using var = nil::crypto3::math::linear_variable<curve::scalar_field_type>;
    snark_type::constraint_system_type circuit;
    circuit.primary_input_size = 4;
    circuit.auxiliary_input_size = 1;
    circuit.add_constraint({var(1), var(2), var(5)});
    circuit.add_constraint({var(5), var(3), var(4)});
    const statement::primary_input_type inputs {2, 3, 4, 24};
    const auto [pk, dense] = snark_type::generate(circuit);
    const auto proof = snark_type::prove(pk, inputs, {6});
    BOOST_REQUIRE(snark_type::verify(dense, inputs, proof));

    // Fold the second input into the constant, leaving a gap between the remaining coefficients.
    auto sparse = dense;
    const auto &ic = dense.gamma_ABC_g1;
    sparse.gamma_ABC_g1 = ic.accumulate_chunk(inputs.begin() + 1, inputs.begin() + 2, 1);
    BOOST_REQUIRE(sparse.gamma_ABC_g1.rest.indices == (std::vector<std::size_t> {0, 2, 3}));
    BOOST_CHECK(sparse.gamma_ABC_g1.first == ic.first + ic.rest.values[1] * inputs[1]);
    BOOST_CHECK(snark_type::verify(sparse, inputs, proof));

    auto changed = inputs;
    changed.back() += 1;
    BOOST_CHECK(!snark_type::verify(dense, changed, proof));
    BOOST_CHECK(!snark_type::verify(sparse, changed, proof));
}

BOOST_AUTO_TEST_CASE(prepares_five_ordered_scalars_with_the_finite_point_policy) {
    auto key = simple_key();
    const auto g = g1::one();
    key.gamma_ABC_g1 = {g, std::vector<g1> {g * 2, g * 3, g * 4, g * 5, g * 6}};
    const auto policy = statement::proof_point_policy::finite_only;
    const auto prepared = statement::prepare(key, {1, 2, 0, 3, 4}, policy);
    BOOST_REQUIRE(prepared);
    BOOST_CHECK(prepared->proof_points == policy);
    BOOST_CHECK(prepared->accumulated_input == g * (1 + 2 * 1 + 3 * 2 + 4 * 0 + 5 * 3 + 6 * 4));
}

BOOST_AUTO_TEST_CASE(replays_the_saved_local_key_and_both_proofs) {
    const auto key = groth16_square_fixture::verification_key();
    const auto prepared = statement::prepare(key, {9});
    BOOST_REQUIRE(prepared);
    const auto proofs = groth16_square_fixture::proofs();
    BOOST_CHECK(proofs[0] != proofs[1]);
    for (const auto &proof : proofs) {
        BOOST_CHECK(snark_type::verify(key, {9}, proof));
        BOOST_CHECK(folded_verifies(*prepared, proof));
        BOOST_CHECK(!snark_type::verify(key, {10}, proof));
    }
}

BOOST_AUTO_TEST_CASE(identities_and_invalid_key_elements) {
    auto key = simple_key();
    const auto cancelled = statement::prepare(key, {-curve::scalar_field_type::value_type::one()});
    BOOST_REQUIRE(cancelled);
    BOOST_CHECK(cancelled->accumulated_input.is_zero());
    BOOST_CHECK(cancelled->pairing_target.is_one());
    key.gamma_g2 = key.delta_g2 = g2::zero();
    key.gamma_ABC_g1 = {g1::one(), std::vector<g1> {}};
    const auto empty_inputs = statement::prepare(key, {});
    BOOST_REQUIRE(empty_inputs);
    BOOST_CHECK(empty_inputs->pairing_target.is_one());
    BOOST_CHECK(empty_inputs->delta_precomp.is_zero);

    key = simple_key();
    key.gamma_ABC_g1.first = g1(0, 0);
    BOOST_CHECK(!statement::prepare(key, {0}));
    key = simple_key();
    key.gamma_ABC_g1.rest.values[0] = g1(0, 0);
    BOOST_CHECK(!statement::prepare(key, {0}));
    key = simple_key();
    key.delta_g2.Y = g2::field_type::value_type::zero();
    BOOST_CHECK(!statement::prepare(key, {0}));
    key = simple_key();
    key.alpha_g1_beta_g2 = gt::zero();
    BOOST_CHECK(!statement::prepare(key, {0}));
    key.alpha_g1_beta_g2 = -gt::one();
    BOOST_CHECK(!statement::prepare(key, {0}));
}

BOOST_AUTO_TEST_CASE(rejects_an_on_twist_key_point_outside_g2) {
    using fp2 = g2::field_type::value_type;
    const auto rhs = fp2::one() + statement::g2_type::params_type::b;
    BOOST_REQUIRE(rhs.is_square());
    const g2 point(fp2::one(), rhs.sqrt());
    BOOST_REQUIRE(point.is_well_formed());
    BOOST_REQUIRE(!nil::crypto3::algebra::curves::detail::subgroup_check(point));
    auto key = simple_key();
    key.gamma_g2 = point;
    BOOST_CHECK(!statement::prepare(key, {0}));
    key = simple_key();
    key.delta_g2 = point;
    BOOST_CHECK(!statement::prepare(key, {0}));
}
