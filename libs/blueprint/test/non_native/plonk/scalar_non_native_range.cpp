//---------------------------------------------------------------------------//
// Copyright (c) 2022 Polina Chernyshova <pockvokhbtra@nil.foundation>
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

#define BOOST_TEST_MODULE blueprint_plonk_non_native_scalar_range_test

#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/curves/pallas.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/pallas.hpp>

#include <nil/crypto3/algebra/curves/ed25519.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/ed25519.hpp>
#include <nil/crypto3/random/algebraic_engine.hpp>

#include <nil/crypto3/hash/keccak.hpp>

#include <nil/blueprint/blueprint/plonk/circuit.hpp>
#include <nil/blueprint/blueprint/plonk/assignment.hpp>
#include <nil/blueprint/components/algebra/curves/edwards/plonk/non_native/scalar_non_native_range.hpp>

#include "../../test_plonk_component.hpp"

using namespace nil;

template<typename BlueprintFieldType>
void test_scalar_non_native_range(std::vector<typename BlueprintFieldType::value_type> public_input,
                                  bool expected_to_pass,
                                  bool check_proof = TEST_PLONK_COMPONONENT_VERIFY_REAL_PLACEHOLDER_PROOF,
                                  const std::map<std::pair<std::size_t, std::size_t>,
                                                 typename BlueprintFieldType::value_type> &patches = {}) {

    using ed25519_type = crypto3::algebra::curves::ed25519;
    constexpr std::size_t WitnessColumns = 9;
    constexpr std::size_t PublicInputColumns = 1;
    constexpr std::size_t ConstantColumns = 0;
    constexpr std::size_t SelectorColumns = 4;
    zk::snark::plonk_table_description<BlueprintFieldType> desc = {WitnessColumns, PublicInputColumns, ConstantColumns,
                                                                   SelectorColumns};
    using ArithmetizationType = crypto3::zk::snark::plonk_constraint_system<BlueprintFieldType>;
    using AssignmentType = blueprint::assignment<ArithmetizationType>;
    using hash_type = crypto3::hashes::keccak_1600<256>;
    constexpr std::size_t Lambda = 1;

    using var = crypto3::zk::snark::plonk_variable<typename BlueprintFieldType::value_type>;

    using component_type = blueprint::components::scalar_non_native_range<ArithmetizationType, ed25519_type>;

    typename component_type::input_type instance_input = {var(0, 0, false, var::column_type::public_input)};

    auto result_check = [&](AssignmentType &assignment, typename component_type::result_type &result) {
        if (expected_to_pass) {
            using integral_type = typename BlueprintFieldType::integral_type;
            const integral_type mask = (integral_type(1) << 22) - 1;
            auto scalar = public_input.at(0).to_integral();
            for (const auto &limb : result.output) {
                const integral_type expected = scalar & mask;
                BOOST_CHECK(var_value(assignment, limb) == typename BlueprintFieldType::value_type(expected));
                scalar >>= 22;
            }
            BOOST_CHECK(scalar == 0);
        }
    };

    component_type component_instance({0, 1, 2, 3, 4, 5, 6, 7, 8}, {}, {});

    if (!patches.empty()) {
        auto assign = crypto3::generate_patched_assignments<BlueprintFieldType, component_type>(patches);
        crypto3::test_component_to_fail_custom_assignments<component_type, BlueprintFieldType, hash_type, Lambda>(
            component_instance, desc, public_input, result_check, assign, instance_input);
    } else {
        crypto3::test_component_extended<component_type, BlueprintFieldType, hash_type, Lambda>(
            component_instance, desc, public_input, result_check, instance_input, expected_to_pass,
            nil::blueprint::connectedness_check_type::type::STRONG, "", check_proof);
    }
}

constexpr static const std::size_t random_tests_amount = 10;

BOOST_AUTO_TEST_SUITE(blueprint_plonk_test_suite)

BOOST_AUTO_TEST_CASE(blueprint_non_native_scalar_range_test0) {
    test_scalar_non_native_range<typename crypto3::algebra::curves::pallas::base_field_type>({45524}, true);
}

BOOST_AUTO_TEST_CASE(blueprint_non_native_scalar_range_test1) {
    using field_type = typename crypto3::algebra::curves::pallas::base_field_type;

    const typename field_type::integral_type ed25519_scalar_modulus =
        crypto3::algebra::curves::ed25519::scalar_field_type::modulus;
    typename field_type::value_type ones =
        0x0fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff_cppui_modular255;

    test_scalar_non_native_range<field_type>({typename field_type::value_type(ed25519_scalar_modulus - 1)}, true, true);

    test_scalar_non_native_range<field_type>({typename field_type::value_type(ones)}, true);

    test_scalar_non_native_range<field_type>({1}, true);

    test_scalar_non_native_range<field_type>({0}, true);

    nil::crypto3::random::algebraic_engine<field_type> rand;
    boost::random::mt19937 seed_seq;
    rand.seed(seed_seq);

    typename field_type::value_type r;
    typename field_type::integral_type r_integral;

    for (std::size_t i = 0; i < random_tests_amount; i++) {
        r = rand();
        r_integral = typename field_type::integral_type(r.to_integral());
        r_integral = r_integral % ed25519_scalar_modulus;
        r = typename field_type::value_type(r_integral);
        test_scalar_non_native_range<field_type>({r}, true);
    }
}

BOOST_AUTO_TEST_CASE(blueprint_non_native_scalar_range_rejects_changed_limb) {
    using field_type = crypto3::algebra::curves::pallas::base_field_type;
    // The low limb is in witness column 1 of the first row.
    test_scalar_non_native_range<field_type>({1}, false, false, {{{0, 1}, 0}});
}

BOOST_AUTO_TEST_CASE(blueprint_non_native_scalar_range_test_must_fail) {
    using field_type = crypto3::algebra::curves::pallas::base_field_type;

    nil::crypto3::random::algebraic_engine<field_type> rand;
    boost::random::mt19937 seed_seq;
    rand.seed(seed_seq);

    const typename field_type::integral_type modulus = crypto3::algebra::curves::ed25519::scalar_field_type::modulus;
    const field_type::integral_type invalid_count = field_type::modulus - modulus;
    test_scalar_non_native_range<field_type>({modulus}, false, true);
    test_scalar_non_native_range<field_type>({modulus + 1}, false, true);
    test_scalar_non_native_range<field_type>({(typename field_type::integral_type(1) << 253)}, false);
    test_scalar_non_native_range<field_type>({field_type::modulus - 1}, false);
    for (std::size_t i = 0; i < random_tests_amount; ++i) {
        const field_type::integral_type offset = rand().to_integral() % invalid_count;
        test_scalar_non_native_range<field_type>({modulus + offset}, false);
    }
}

BOOST_AUTO_TEST_SUITE_END()
