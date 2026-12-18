//---------------------------------------------------------------------------//
// Copyright (c) 2018-2021 Mikhail Komarov <nemo@nil.foundation>
// Copyright (c) 2020-2021 Nikita Kaskov <nbering@nil.foundation>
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
// @file Test program that exercises the ppzkSNARK (first generator, then
// prover, then verifier) on a synthetic R1CS instance.
//---------------------------------------------------------------------------//

#define BOOST_TEST_MODULE r1cs_gg_ppzksnark_test

#include <boost/test/unit_test.hpp>
#include <boost/random/uniform_int_distribution.hpp>

#include <array>
#include <cassert>
#include <cstdio>
#include <stdexcept>
#include <utility>

#include <nil/crypto3/algebra/curves/bls12.hpp>
#include <nil/crypto3/algebra/curves/params/multiexp/bls12.hpp>
#include <nil/crypto3/algebra/curves/params/wnaf/bls12.hpp>
#include <nil/crypto3/algebra/curves/mnt4.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/bls12.hpp>
#include <nil/crypto3/algebra/fields/mnt4/base_field.hpp>
#include <nil/crypto3/algebra/fields/mnt4/scalar_field.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/mnt4.hpp>
#include <nil/crypto3/algebra/curves/params/multiexp/mnt4.hpp>
#include <nil/crypto3/algebra/curves/params/wnaf/mnt4.hpp>
#include <nil/crypto3/algebra/pairing/bls12.hpp>
#include <nil/crypto3/algebra/pairing/mnt4.hpp>
#include <nil/crypto3/algebra/pairing/mnt6.hpp>
#include <nil/crypto3/algebra/algorithms/pair.hpp>
#include <nil/crypto3/zk/algorithms/generate.hpp>

#include "../r1cs_examples.hpp"
#include "run_r1cs_gg_ppzksnark.hpp"

using namespace nil::crypto3::zk::snark;
using namespace nil::crypto3::algebra;

namespace {
    using curve = curves::bls12<381>;
    using field = curve::scalar_field_type;
    using integer = field::integral_type;
    using generator = r1cs_gg_ppzksnark_generator<curve>;
    using scheme = r1cs_gg_ppzksnark<curve>;

    template<proving_mode Mode>
    using scheme_for =
        r1cs_gg_ppzksnark<curve, r1cs_gg_ppzksnark_generator<curve, Mode>, r1cs_gg_ppzksnark_prover<curve, Mode>,
                          r1cs_gg_ppzksnark_verifier_strong_input_consistency<curve, Mode>, Mode>;
    using aggregate = scheme_for<proving_mode::aggregate>;
    using encrypted = scheme_for<proving_mode::encrypted_input>;

    scheme::constraint_system_type square_circuit() {
        using var = nil::crypto3::math::linear_variable<field>;
        scheme::constraint_system_type circuit;
        circuit.primary_input_size = 1;
        circuit.auxiliary_input_size = 1;
        circuit.add_constraint({var(2), var(2), var(1)});
        return circuit;
    }

    template<typename Scheme>
    void check_matrix_transfer() {
        auto circuit = square_circuit();
        const auto *rows = circuit.constraints.data();
        const auto *terms = rows->a.terms.data();
        const auto keys = nil::crypto3::zk::generate<Scheme>(std::move(circuit));
        const auto &stored = keys.first.constraint_system.constraints;
        BOOST_REQUIRE_EQUAL(stored.size(), 1);
        BOOST_REQUIRE(stored.data() == rows);
        BOOST_CHECK(stored.front().a.terms.data() == terms);
    }

    // Match random_element's inclusive range so each engine call supplies one complete scalar.
    struct scripted_generator {
        using result_type = integer;
        static inline std::array<integer, 7> samples;
        std::size_t position = 0;

        static result_type min() {
            return 0;
        }
        static result_type max() {
            return field::modulus;
        }
        result_type operator()() {
            return samples.at(position++);
        }
    };
    using distribution = boost::random::uniform_int_distribution<integer>;
}    // namespace

template<typename CurveType>
void run_r1cs_gg_ppzksnark_basic_test(std::size_t num_constraints, std::size_t input_size) {
    r1cs_example<typename CurveType::scalar_field_type> example =
        generate_r1cs_example_with_binary_input<typename CurveType::scalar_field_type>(num_constraints, input_size);
    const bool bit = run_r1cs_gg_ppzksnark<CurveType>(example);
    BOOST_CHECK(bit);
}

BOOST_AUTO_TEST_SUITE(r1cs_gg_ppzksnark_test_suite)

BOOST_AUTO_TEST_CASE(r1cs_gg_ppzksnark_basic_test) {
    run_r1cs_gg_ppzksnark_basic_test<curves::mnt4<298>>(100, 10);
}

BOOST_AUTO_TEST_CASE(default_setup_uses_fresh_keys) {
    const auto circuit = square_circuit();
    const auto [pk, vk] = scheme::generate(circuit);
    BOOST_CHECK(!pk.alpha_g1.is_zero());
    BOOST_CHECK(!pk.beta_g2.is_zero());
    BOOST_CHECK(!vk.gamma_g2.is_zero());
    BOOST_CHECK(!vk.delta_g2.is_zero());
    BOOST_CHECK(vk.gamma_g2 != vk.delta_g2);
    BOOST_REQUIRE(!pk.H_query.empty());
    BOOST_CHECK(!pk.H_query.front().is_zero());

    const auto proof = scheme::prove(pk, {49}, {7});
    BOOST_CHECK(scheme::verify(vk, {49}, proof));
    BOOST_CHECK(!scheme::verify(vk, {50}, proof));
    const auto other = scheme::generate(circuit);
    BOOST_CHECK(vk != other.second);
    BOOST_CHECK(!scheme::verify(other.second, {49}, proof));
}

BOOST_AUTO_TEST_CASE(aggregation_and_encrypted_input_setup_use_fresh_randomness) {
    const auto circuit = square_circuit();
    const auto encrypted_keys = encrypted::generate<encrypted::keypair_type>(circuit);
    BOOST_CHECK(encrypted_keys.second.gamma_g2 != encrypted_keys.second.delta_g2);
    const auto aggregate_keys = aggregate::generate(circuit);
    BOOST_CHECK(aggregate_keys.second.gamma_g2 != aggregate_keys.second.delta_g2);
    BOOST_CHECK(aggregate_keys.second.gamma_g2 != encrypted_keys.second.gamma_g2);
    const auto srs = aggregate::generate(2);
    BOOST_CHECK(srs.second.g_alpha != srs.second.g_beta);
    BOOST_CHECK(srs.second.g_alpha != aggregate::generate(2).second.g_alpha);
}

BOOST_AUTO_TEST_CASE(generate_transfers_matrix_storage_in_all_modes) {
    check_matrix_transfer<scheme>();
    check_matrix_transfer<aggregate>();
    check_matrix_transfer<encrypted>();
}

BOOST_AUTO_TEST_CASE(setup_reuses_owned_rows_and_preserves_borrowed_rows_when_swapping_ab) {
    using var = nil::crypto3::math::linear_variable<field>;
    const var output(1), x(2), square(3);
    nil::crypto3::math::linear_combination<var> sum(x);
    sum.add_term(square);
    scheme::constraint_system_type circuit;
    circuit.primary_input_size = 1;
    circuit.auxiliary_input_size = 2;
    circuit.add_constraint({x, x, square});
    circuit.add_constraint({x, sum, output});
    BOOST_REQUIRE(circuit.is_valid());
    BOOST_REQUIRE(circuit.is_satisfied({36}, {3, 9}));

    const auto original = circuit;
    const auto *rows = circuit.constraints.data();
    const auto *a = rows[1].a.terms.data();
    const auto *b = rows[1].b.terms.data();
    const auto *c = rows[1].c.terms.data();
    scripted_generator::samples = {2, 3, 5, 7, 11, 13, 17};
    const auto borrowed = generator::process<scheme::keypair_type, distribution, scripted_generator>(circuit);
    BOOST_REQUIRE(circuit == original);
    BOOST_CHECK(circuit.constraints.data() == rows);
    BOOST_CHECK(borrowed.first.constraint_system.constraints.data() != rows);

    // B touches both private variables. Setup swaps A and B before building the QAP.
    scheme::keypair_type owned;
    owned = generator::process<scheme::keypair_type, distribution, scripted_generator>(std::move(circuit));
    BOOST_CHECK(owned == borrowed);
    const auto &stored = owned.first.constraint_system.constraints;
    BOOST_REQUIRE_EQUAL(stored.size(), 2);
    BOOST_REQUIRE(stored.data() == rows);
    BOOST_CHECK(stored[1].a.terms.data() == b);
    BOOST_CHECK(stored[1].b.terms.data() == a);
    BOOST_CHECK(stored[1].c.terms.data() == c);

    const auto proof = scheme::prove(owned.first, {36}, {3, 9});
    BOOST_CHECK(scheme::verify(owned.second, {36}, proof));
    BOOST_CHECK(!scheme::verify(owned.second, {37}, proof));
}

BOOST_AUTO_TEST_CASE(custom_setup_consumes_one_sequence_across_all_draws) {
    const auto circuit = square_circuit();
    // t, alpha, beta, gamma, delta, G1 scalar, G2 scalar
    scripted_generator::samples = {2, 3, 5, 7, 11, 13, 17};
    const auto [pk, vk] = generator::process<scheme::keypair_type, distribution, scripted_generator>(circuit);
    const auto g1 = curve::g1_type<>::value_type::one() * 13;
    const auto g2 = curve::g2_type<>::value_type::one() * 17;
    BOOST_REQUIRE_EQUAL(pk.H_query.size(), 2);
    BOOST_CHECK(pk.H_query[1] == pk.H_query[0] * 2);
    BOOST_CHECK(pk.alpha_g1 == g1 * 3);
    BOOST_CHECK(pk.beta_g2 == g2 * 5);
    BOOST_CHECK(vk.gamma_g2 == g2 * 7);
    BOOST_CHECK(vk.delta_g2 == g2 * 11);

    const auto extended = encrypted::generate<encrypted::keypair_type, distribution, scripted_generator>(circuit);
    BOOST_CHECK(extended.second.gamma_g1 == g1 * 7);
    const auto aggregated = aggregate::generate<distribution, scripted_generator>(circuit);
    BOOST_CHECK(aggregated.second.gamma_g2 == vk.gamma_g2);
    const auto srs = aggregate::generate<distribution, scripted_generator>(2);
    BOOST_CHECK(srs.second.g_alpha == srs.second.g * 2);
    BOOST_CHECK(srs.second.g_beta == srs.second.g * 3);
}

BOOST_AUTO_TEST_CASE(setup_rejects_degenerate_samples) {
    const auto circuit = square_circuit();
    const auto setup = [&] {
        return generator::process<scheme::keypair_type, distribution, scripted_generator>(circuit);
    };
    const std::array<integer, 7> valid {2, 3, 5, 7, 11, 13, 17};
    for (std::size_t i = 0; i < valid.size(); ++i) {
        BOOST_TEST_CONTEXT("draw " << i) {
            scripted_generator::samples = valid;
            scripted_generator::samples[i] = 0;
            BOOST_CHECK_THROW(setup(), std::invalid_argument);
            scripted_generator::samples[i] = field::modulus;
            BOOST_CHECK_THROW(setup(), std::invalid_argument);
        }
    }

    scripted_generator::samples = {1, 3, 5, 7, 11, 13, 17};    // t lies on the QAP domain
    BOOST_CHECK_THROW(setup(), std::invalid_argument);
    scripted_generator::samples = {2, 3, 5, 7, 7, 13, 17};
    BOOST_CHECK_THROW(setup(), std::invalid_argument);
    BOOST_CHECK_THROW(scheme::generate({}), std::invalid_argument);

    scripted_generator::samples = {0, 3};
    BOOST_CHECK_THROW((aggregate::generate<distribution, scripted_generator>(2)), std::invalid_argument);
    scripted_generator::samples = {2, 2};
    BOOST_CHECK_THROW((aggregate::generate<distribution, scripted_generator>(2)), std::invalid_argument);
}

BOOST_AUTO_TEST_SUITE_END()
