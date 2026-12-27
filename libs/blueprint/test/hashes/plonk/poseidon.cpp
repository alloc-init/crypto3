//---------------------------------------------------------------------------//
// Copyright (c) 2021-2022 Mikhail Komarov <nemo@nil.foundation>
// Copyright (c) 2021-2022 Nikita Kaskov <nbering@nil.foundation>
// Copyright (c) 2022 Alisa Cherniaeva <a.cherniaeva@nil.foundation>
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

#define BOOST_TEST_MODULE plonk_poseidon_test

#include <array>
#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/fields/bls12/scalar_field.hpp>
#include <nil/crypto3/algebra/curves/vesta.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/vesta.hpp>
#include <nil/crypto3/algebra/curves/pallas.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/pallas.hpp>

#include <nil/crypto3/hash/keccak.hpp>

#include <nil/blueprint/blueprint/plonk/assignment.hpp>
#include <nil/blueprint/blueprint/plonk/circuit.hpp>
#include <nil/blueprint/components/hashes/poseidon/plonk/poseidon.hpp>

#include <nil/crypto3/random/algebraic_engine.hpp>

#include "../../test_plonk_component.hpp"
#include "pasta_poseidon_reference.hpp"

using namespace nil;

using blueprint::test::calculate_expected_poseidon;
using blueprint::test::pasta_state;

template<typename BlueprintFieldType>
void test_poseidon(const pasta_state<BlueprintFieldType> &public_input,
                   const pasta_state<BlueprintFieldType> &expected_res) {
    using FieldType = BlueprintFieldType;

    constexpr std::size_t WitnessColumns = 15;
    constexpr std::size_t PublicInputColumns = 1;
    constexpr std::size_t ConstantColumns = 0;
    constexpr std::size_t SelectorColumns = 11;

    zk::snark::plonk_table_description<BlueprintFieldType> desc(
        WitnessColumns, PublicInputColumns, ConstantColumns, SelectorColumns);
    using ArithmetizationType = crypto3::zk::snark::plonk_constraint_system<BlueprintFieldType>;
    using AssignmentType = blueprint::assignment<ArithmetizationType>;

    using component_type = blueprint::components::poseidon<ArithmetizationType, FieldType>;
    using hash_type = nil::crypto3::hashes::keccak_1600<256>;
    using var = crypto3::zk::snark::plonk_variable<typename BlueprintFieldType::value_type>;
    constexpr std::size_t Lambda = 5;

    std::array<var, component_type::state_size> input_state_var = {var(0, 0, false, var::column_type::public_input),
                                                                   var(0, 1, false, var::column_type::public_input),
                                                                   var(0, 2, false, var::column_type::public_input)};
    typename component_type::input_type instance_input = {input_state_var};

#ifdef BLUEPRINT_PLONK_PROFILING_ENABLED
    for (std::uint32_t i = 0; i < component_type::state_size; i++) {
        std::cout << "input[" << i << "]   : " << public_input[i] << "\n";
    }
#endif

    auto result_check = [&expected_res](AssignmentType &assignment, typename component_type::result_type &real_res) {
        for (std::uint32_t i = 0; i < component_type::state_size; i++) {
#ifdef BLUEPRINT_PLONK_PROFILING_ENABLED
            std::cout << "expected[" << i << "]: " << expected_res[i] << "\n";
            std::cout << "real[" << i << "]    : " << var_value(assignment, real_res.output_state[i]) << "\n";
#endif
            BOOST_CHECK_EQUAL(expected_res[i], var_value(assignment, real_res.output_state[i]));
        }
    };

    component_type component_instance({0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14}, {}, {0});

    crypto3::test_component<component_type, BlueprintFieldType, hash_type, Lambda>(
        component_instance, desc, public_input, result_check, instance_input);
}

template<typename FieldType>
void test_poseidon_specific_data(const pasta_state<FieldType> &zero_state_output) {
    pasta_state<FieldType> input = {0, 1, 1};
    test_poseidon<FieldType>(input, calculate_expected_poseidon<FieldType>(input));

    input = {0, 0, 0};
    test_poseidon<FieldType>(input, zero_state_output);

    input = {1, 2, 3};
    test_poseidon<FieldType>(input, calculate_expected_poseidon<FieldType>(input));

    input = {-1, -1, -1};
    test_poseidon<FieldType>(input, calculate_expected_poseidon<FieldType>(input));

    typename FieldType::value_type threeFFF =
        0x3FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF_cppui_modular256;
    input = {threeFFF, threeFFF, threeFFF};
    test_poseidon<FieldType>(input, calculate_expected_poseidon<FieldType>(input));
}

template<typename FieldType, std::size_t RandomDataTestsAmount>
void test_poseidon_random_data() {
    using generator_type = nil::crypto3::random::algebraic_engine<FieldType>;
    generator_type g;
    boost::random::mt19937 seed_seq;
    g.seed(seed_seq);
    pasta_state<FieldType> input;

    for (std::size_t i = 0; i < RandomDataTestsAmount; i++) {
        input = {g(), g(), g()};
        test_poseidon<FieldType>(input, calculate_expected_poseidon<FieldType>(input));
    }
}

constexpr static const std::size_t random_data_tests_amount = 10;

BOOST_AUTO_TEST_SUITE(blueprint_plonk_poseidon_test_suite)

BOOST_AUTO_TEST_CASE(blueprint_plonk_poseidon_test_vesta) {
    using field_type = typename crypto3::algebra::curves::vesta::base_field_type;
    // Zero-state output of the original Crypto3 Pasta permutation (e613e32bc).
    test_poseidon_specific_data<field_type>(
        {0x3a3374a061464ec0aac7e0ff04346926c579d542f9d205a670ce4c18c004e5c1_cppui_modular255,
         0xccdfb5a9baa1a0251207fcdf0e718386d99d1594342b6cac24708db0a9aafe_cppui_modular255,
         0x344eb77f2afe4a836d18c2eaca5dfde71ee7360822cfabd360c005e6c69cf039_cppui_modular255});
    test_poseidon_random_data<field_type, random_data_tests_amount>();
}

BOOST_AUTO_TEST_CASE(blueprint_plonk_poseidon_test_pallas) {
    using field_type = typename crypto3::algebra::curves::pallas::base_field_type;
    test_poseidon_specific_data<field_type>(
        {0x2fadbe2852044d028597455bc2abbd1bc873af205dfabb8a304600f3e09eeba8_cppui_modular255,
         0x160a4d666ff9427dc907a5358b16c6966eb386213ce7994f87c8970f7db8cdc3_cppui_modular255,
         0x35626947fa1063436f4e5434029ccaec64075c9fc80034c0923054a2b1d30bd2_cppui_modular255});
    test_poseidon_random_data<field_type, random_data_tests_amount>();
}

// BOOST_AUTO_TEST_CASE(blueprint_plonk_poseidon_test_bls12) {
//     using field_type = typename crypto3::algebra::fields::bls12_fr<381>;
//     test_poseidon_specfic_data<field_type>();
//     test_poseidon_random_data<field_type, random_data_tests_amount>();
// }

BOOST_AUTO_TEST_SUITE_END()
