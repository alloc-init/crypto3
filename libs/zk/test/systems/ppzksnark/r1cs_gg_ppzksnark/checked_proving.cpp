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

#define BOOST_TEST_MODULE checked_proving_test

#include <boost/test/unit_test.hpp>

#include <cstddef>
#include <limits>
#include <stdexcept>

#include <nil/crypto3/algebra/curves/bls12.hpp>
#include <nil/crypto3/algebra/curves/params/multiexp/bls12.hpp>
#include <nil/crypto3/algebra/curves/params/wnaf/bls12.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/bls12.hpp>
#include <nil/crypto3/algebra/pairing/bls12.hpp>
#include <nil/crypto3/zk/snark/systems/ppzksnark/r1cs_gg_ppzksnark.hpp>

BOOST_AUTO_TEST_CASE(groth16_checks_the_assignment_before_proving) {
    using curve_type = nil::crypto3::algebra::curves::bls12_381;
    using proof_system = nil::crypto3::zk::snark::r1cs_gg_ppzksnark<curve_type>;
    using variable = nil::crypto3::math::linear_variable<curve_type::scalar_field_type>;

    // Publish the cube of a private input, with its square as an intermediate wire.
    proof_system::constraint_system_type circuit;
    circuit.primary_input_size = 1;
    circuit.auxiliary_input_size = 2;
    circuit.add_constraint({variable(2), variable(2), variable(3)});
    circuit.add_constraint({variable(3), variable(2), variable(1)});
    auto [pk, vk] = proof_system::generate(circuit);

    BOOST_CHECK_THROW(proof_system::prove(pk, {}, {2, 4}), std::invalid_argument);
    BOOST_CHECK_THROW(proof_system::prove(pk, {8, 0}, {2, 4}), std::invalid_argument);
    BOOST_CHECK_THROW(proof_system::prove(pk, {8}, {2}), std::invalid_argument);
    BOOST_CHECK_THROW(proof_system::prove(pk, {8}, {2, 4, 0}), std::invalid_argument);
    // The concatenated assignment would satisfy both equations with the wrong split.
    BOOST_CHECK_THROW(proof_system::prove(pk, {8, 2}, {4}), std::invalid_argument);

    BOOST_CHECK_THROW(proof_system::prove(pk, {9}, {2, 4}), std::invalid_argument);
    BOOST_CHECK_THROW(proof_system::prove(pk, {8}, {2, 5}), std::invalid_argument);

    // Mixed addition handles zero and one directly, leaving an empty multiexponentiation.
    for (int x : {0, 1, 2}) {
        BOOST_TEST_CONTEXT("private input " << x) {
            const proof_system::primary_input_type input {x * x * x};
            const auto proof = proof_system::prove(pk, input, {x, x * x});
            BOOST_CHECK(proof_system::verify(vk, input, proof));
        }
    }

    pk.constraint_system.constraints.back().c.terms.front().index = std::numeric_limits<std::size_t>::max();
    BOOST_CHECK_THROW(proof_system::prove(pk, {8}, {2, 4}), std::out_of_range);
}

BOOST_AUTO_TEST_CASE(proving_borrows_inputs_and_preserves_sparse_constant_terms) {
    using curve_type = nil::crypto3::algebra::curves::bls12_381;
    using proof_system = nil::crypto3::zk::snark::r1cs_gg_ppzksnark<curve_type>;
    using variable = nil::crypto3::math::linear_variable<curve_type::scalar_field_type>;
    using scalar = curve_type::scalar_field_type::value_type;
    proof_system::constraint_system_type circuit;
    circuit.primary_input_size = 1;
    circuit.auxiliary_input_size = 2;
    // The B query has a constant term and skips the public input at wire one.
    circuit.add_constraint({variable(2), scalar(1) + variable(3), variable(1)});
    circuit.add_constraint({scalar(1) + variable(2), variable(0), variable(3)});
    circuit.add_constraint({variable(0), variable(0), variable(0)});
    circuit.add_constraint({variable(3), variable(2), scalar(12)});
    const auto [pk, vk] = proof_system::generate(circuit);
    const proof_system::primary_input_type primary {15};
    const proof_system::auxiliary_input_type auxiliary {3, 4};
    const auto proof = proof_system::prove(pk, primary, auxiliary);
    BOOST_CHECK(proof_system::verify(vk, primary, proof));
    BOOST_CHECK_THROW(proof_system::prove(pk, {14}, auxiliary), std::invalid_argument);
    BOOST_CHECK(primary == proof_system::primary_input_type {15});
    BOOST_CHECK(auxiliary == (proof_system::auxiliary_input_type {3, 4}));
}
