//---------------------------------------------------------------------------//
// Copyright (c) 2024 Valeh Farzaliyev <estoniaa@nil.foundation>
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

#define BOOST_TEST_MODULE blueprint_verifiers_placeholder_negates_test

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
#include <nil/blueprint/components/systems/snark/plonk/verifier/batch_arithmetic.hpp>

#include "../../test_plonk_component.hpp"

using namespace nil;

template<typename BlueprintFieldType, std::size_t WitnessColumns, std::size_t ArraySize,
         typename Layout = blueprint::witness_layout::flexible>
void test_negate(const std::vector<typename BlueprintFieldType::value_type> &array, bool check_each_output = false) {
    constexpr std::size_t PublicInputColumns = 1;
    constexpr std::size_t ConstantColumns = 0;
    constexpr std::size_t SelectorColumns = 1;
    zk::snark::plonk_table_description<BlueprintFieldType> desc(WitnessColumns, PublicInputColumns, ConstantColumns,
                                                                SelectorColumns);
    using ArithmetizationType = crypto3::zk::snark::plonk_constraint_system<BlueprintFieldType>;
    using hash_type = nil::crypto3::hashes::keccak_1600<256>;
    constexpr std::size_t Lambda = 40;
    using AssignmentType = nil::blueprint::assignment<ArithmetizationType>;

    using value_type = typename BlueprintFieldType::value_type;
    using var = crypto3::zk::snark::plonk_variable<value_type>;

    using component_type = blueprint::components::negate<ArithmetizationType, BlueprintFieldType, Layout>;

    typename component_type::input_type instance_input;
    instance_input.x.reserve(ArraySize);
    for (std::size_t i = 0; i < ArraySize; i++) {
        instance_input.x.emplace_back(var(0, i, false, var::column_type::public_input));
    }

    std::vector<value_type> public_input;
    for (std::size_t i = 0; i < ArraySize; i++) {
        public_input.push_back(array[i]);
    }

    auto result_check = [&array](AssignmentType &assignment, typename component_type::result_type &real_res) {
        BOOST_REQUIRE(real_res.output.size() == ArraySize);
        for (std::size_t i = 0; i < ArraySize; i++) {
            if (var_value(assignment, real_res.output[i]) + array[i] != 0) {
                std::cout << "Block " << i << ": var = " << real_res.output[i]
                          << " values = " << var_value(assignment, real_res.output[i]) << " != " << (0 - array[i])
                          << std::endl;
            }
            BOOST_REQUIRE(var_value(assignment, real_res.output[i]) + array[i] == 0);
        }
    };

    std::array<std::uint32_t, WitnessColumns> witnesses;
    for (std::uint32_t i = 0; i < WitnessColumns; i++) {
        witnesses[i] = i;
    }

    component_type component_instance =
        component_type(witnesses, std::array<std::uint32_t, 1> {0}, std::array<std::uint32_t, 1> {0}, ArraySize);
    constexpr auto width = blueprint::witness_layout::columns<Layout>(WitnessColumns);
    BOOST_CHECK_EQUAL(component_instance.witness_amount(), width);
    BOOST_CHECK_EQUAL(component_instance.rows_amount, component_type::get_rows_amount(WitnessColumns, ArraySize));
    auto connectedness = nil::blueprint::connectedness_check_type::type::WEAK;
    nil::crypto3::test_component<component_type, BlueprintFieldType, hash_type, Lambda>(
        component_instance, desc, public_input, result_check, instance_input, connectedness, ArraySize);

    if (check_each_output) {
        constexpr std::size_t per_row = width / 2;
        for (std::size_t i = 0; i < ArraySize; ++i) {
            const value_type wrong = -array[i] + value_type::one();
            const std::map<std::pair<std::size_t, std::size_t>, value_type> patch = {
                {{i / per_row, 2 * (i % per_row) + 1}, wrong}};
            auto assign = crypto3::generate_patched_assignments<BlueprintFieldType, component_type>(patch);
            nil::crypto3::test_component_to_fail_custom_assignments<component_type, BlueprintFieldType, hash_type,
                                                                    Lambda>(
                component_instance, desc, public_input, [](auto &, auto &) { }, assign, instance_input, connectedness,
                ArraySize);
        }
    }
}

template<typename BlueprintFieldType, std::size_t WitnessAmount, std::size_t RandomTestsAmount>
void negate_tests() {
    static boost::random::mt19937 seed_seq;
    static nil::crypto3::random::algebraic_engine<BlueprintFieldType> generate_random(seed_seq);
    boost::random::uniform_int_distribution<> t_dist(0, 1);

    for (std::size_t i = 0; i < RandomTestsAmount; i++) {
        test_negate<BlueprintFieldType, WitnessAmount, 6>({generate_random(), generate_random(), generate_random(),
                                                           generate_random(), generate_random(), generate_random()});
        test_negate<BlueprintFieldType, WitnessAmount, 16>(
            {generate_random(), generate_random(), generate_random(), generate_random(), generate_random(),
             generate_random(), generate_random(), generate_random(), generate_random(), generate_random(),
             generate_random(), generate_random(), generate_random(), generate_random(), generate_random(),
             generate_random()});
    }
}

constexpr static const std::size_t random_tests_amount = 10;

BOOST_AUTO_TEST_SUITE(blueprint_plonk_test_suite)

BOOST_AUTO_TEST_CASE(blueprint_plonk_test_vesta) {
    using field_type = typename crypto3::algebra::curves::vesta::base_field_type;

    negate_tests<field_type, 5, random_tests_amount>();
}

BOOST_AUTO_TEST_CASE(blueprint_plonk_test_pallas) {
    using field_type = typename crypto3::algebra::curves::pallas::base_field_type;

    negate_tests<field_type, 9, random_tests_amount>();
}

BOOST_AUTO_TEST_CASE(blueprint_plonk_test_bls12) {
    using field_type = typename crypto3::algebra::fields::bls12_fr<381>;

    negate_tests<field_type, 13, random_tests_amount>();
}

BOOST_AUTO_TEST_CASE(blueprint_plonk_fixed_negate_layout) {
    using field_type = crypto3::algebra::curves::pallas::base_field_type;
    using layout = blueprint::witness_layout::fixed<4>;
    using component = blueprint::components::plonk_negate<field_type, layout>;
    static_assert(component::get_rows_amount(8, 5) == 3);
    static_assert(blueprint::components::plonk_negate<field_type>::get_rows_amount(8, 5) == 2);
    BOOST_CHECK_THROW(component::get_rows_amount(3, 5), std::invalid_argument);
    test_negate<field_type, 8, 5, layout>({1, 2, 3, 4, 5}, true);
}

BOOST_AUTO_TEST_SUITE_END()
