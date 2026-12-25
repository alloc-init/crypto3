//---------------------------------------------------------------------------//
// Copyright (c) 2023 Elena Tatuzova <d.tabalin@nil.foundation>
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

#define BOOST_TEST_MODULE blueprint_verifiers_placeholder_constant_pow_test

#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/fields/bls12/scalar_field.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/bls12.hpp>
#include <nil/crypto3/algebra/curves/vesta.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/vesta.hpp>
#include <nil/crypto3/algebra/curves/pallas.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/pallas.hpp>
#include <nil/crypto3/zk/snark/arithmetization/plonk/params.hpp>

#include <nil/crypto3/hash/keccak.hpp>
#include <nil/crypto3/random/algebraic_engine.hpp>

#include <nil/blueprint/blueprint/plonk/assignment.hpp>
#include <nil/blueprint/blueprint/plonk/circuit.hpp>
#include <nil/blueprint/components/systems/snark/plonk/verifier/constant_pow.hpp>

#include "../../test_plonk_component.hpp"

using namespace nil;

template<typename BlueprintFieldType, std::size_t WitnessColumns, typename Layout = blueprint::witness_layout::flexible>
void test_constant_pow(const typename BlueprintFieldType::value_type x,
                       const typename BlueprintFieldType::integral_type pow) {
    constexpr std::size_t PublicInputColumns = 1;
    constexpr std::size_t ConstantColumns = 0;
    constexpr std::size_t SelectorColumns = 20;
    zk::snark::plonk_table_description<BlueprintFieldType> desc(WitnessColumns, PublicInputColumns, ConstantColumns,
                                                                SelectorColumns);
    using ArithmetizationType = crypto3::zk::snark::plonk_constraint_system<BlueprintFieldType>;
    using hash_type = nil::crypto3::hashes::keccak_1600<256>;
    constexpr std::size_t Lambda = 40;
    using AssignmentType = nil::blueprint::assignment<ArithmetizationType>;

    using value_type = typename BlueprintFieldType::value_type;
    using var = crypto3::zk::snark::plonk_variable<value_type>;

    using component_type = blueprint::components::constant_pow<ArithmetizationType, BlueprintFieldType, Layout>;

    typename component_type::input_type instance_input;
    instance_input.x = var(0, 0, false, var::column_type::public_input);

    std::vector<value_type> public_input = {x};

    auto result_check = [&x, &pow](AssignmentType &assignment, typename component_type::result_type &real_res) {
        BOOST_REQUIRE(var_value(assignment, real_res.y) == x.pow(pow));
    };

    std::array<std::uint32_t, WitnessColumns> witnesses;
    for (std::uint32_t i = 0; i < WitnessColumns; i++) {
        witnesses[i] = Layout::is_fixed ? WitnessColumns - 1 - i : i;
    }

    component_type component_instance =
        component_type(witnesses, std::array<std::uint32_t, 1> {0}, std::array<std::uint32_t, 1> {0}, pow);
    BOOST_REQUIRE_EQUAL(component_instance.witness_amount(),
                        blueprint::witness_layout::columns<Layout>(WitnessColumns));
    nil::crypto3::test_component<component_type, BlueprintFieldType, hash_type, Lambda>(
        component_instance, desc, public_input, result_check, instance_input,
        nil::blueprint::connectedness_check_type::type::STRONG, pow);
}

template<typename BlueprintFieldType, std::size_t WitnessAmount, std::size_t RandomTestsAmount>
void constant_pow_tests() {
    static boost::random::mt19937 seed_seq;
    static nil::crypto3::random::algebraic_engine<BlueprintFieldType> generate_random(seed_seq);
    boost::random::uniform_int_distribution<> t_dist(0, 1);

    test_constant_pow<BlueprintFieldType, WitnessAmount>(2, 20);
    for (std::size_t i = 0; i < RandomTestsAmount; i++) {
        test_constant_pow<BlueprintFieldType, WitnessAmount>(generate_random(),
                                                             (BlueprintFieldType::modulus - 1) / 4294967296);
    }
}

constexpr static const std::size_t random_tests_amount = 10;

BOOST_AUTO_TEST_SUITE(blueprint_plonk_test_suite)

BOOST_AUTO_TEST_CASE(blueprint_plonk_test_vesta) {
    using field_type = typename crypto3::algebra::curves::vesta::base_field_type;

    constant_pow_tests<field_type, 150, random_tests_amount>();
}

BOOST_AUTO_TEST_CASE(blueprint_plonk_test_pallas) {
    using field_type = typename crypto3::algebra::curves::pallas::base_field_type;

    constant_pow_tests<field_type, 42, random_tests_amount>();
    using fixed = blueprint::components::plonk_constant_pow<field_type, blueprint::witness_layout::fixed<5>>;
    BOOST_CHECK_EQUAL(fixed::get_rows_amount(15, 63), 1);
    BOOST_CHECK_EQUAL(fixed::get_rows_amount(15, 64), 2);
    BOOST_CHECK_THROW(fixed::get_rows_amount(4, 20), std::invalid_argument);
    for (auto exponent : {0, 1, 4, 20, 63, 64, 4095, 4096}) {
        test_constant_pow<field_type, 15, blueprint::witness_layout::fixed<5>>(2, exponent);
    }
}

BOOST_AUTO_TEST_CASE(blueprint_plonk_test_bls12) {
    using field_type = typename crypto3::algebra::fields::bls12_fr<381>;

    constant_pow_tests<field_type, 15, random_tests_amount>();
}

BOOST_AUTO_TEST_SUITE_END()
