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

#define BOOST_TEST_MODULE blueprint_plonk_variable_base_endo_scalar_mul_test

#include <initializer_list>
#include <vector>

#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/curves/pallas.hpp>
#include <nil/crypto3/algebra/curves/vesta.hpp>
#include <nil/crypto3/hash/keccak.hpp>
#include <nil/crypto3/random/algebraic_engine.hpp>
#include <nil/blueprint/components/algebra/curves/pasta/plonk/variable_base_endo_scalar_mul_15_wires.hpp>

#include "../../../test_plonk_component.hpp"

namespace {

    // Start at 2(1 + r), where r is the curve's scalar-field endomorphism eigenvalue.
    // For each pair of challenge bits, most significant first, double and add one of {-1, 1, -r, r}.
    template<typename CurveType>
    struct test_vector {
        typename CurveType::base_field_type::value_type challenge;
        typename CurveType::scalar_field_type::value_type scalar;
    };

    template<typename CurveType>
    void check_endomorphism(std::initializer_list<test_vector<CurveType>> vectors) {
        using namespace nil;
        using field_type = typename CurveType::base_field_type;
        using arithmetization_type = crypto3::zk::snark::plonk_constraint_system<field_type>;
        using component_type =
            blueprint::components::curve_element_variable_base_endo_scalar_mul<arithmetization_type, CurveType>;
        using var = typename component_type::var;
        using hash_type = crypto3::hashes::keccak_1600<256>;
        constexpr std::size_t lambda = 40;

        component_type component({0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14}, {0}, {});
        crypto3::zk::snark::plonk_table_description<field_type> table(15, 1, 1, 3);
        typename component_type::input_type input = {
            {var(0, 0, false, var::column_type::public_input), var(0, 1, false, var::column_type::public_input)},
            var(0, 2, false, var::column_type::public_input)};

        crypto3::random::algebraic_engine<typename CurveType::template g1_type<>> generate_point;
        for (const auto &v : vectors) {
            BOOST_TEST_CONTEXT("challenge = " << v.challenge) {
                const auto point = generate_point();
                const auto affine = point.to_affine();
                const auto expected = (point * v.scalar).to_affine();
                const std::vector<typename field_type::value_type> public_input = {affine.X, affine.Y, v.challenge};

                auto check_result = [&expected](const auto &assignment,
                                                const typename component_type::result_type &result) {
                    BOOST_CHECK_EQUAL(var_value(assignment, result.X), expected.X);
                    BOOST_CHECK_EQUAL(var_value(assignment, result.Y), expected.Y);
                };
                auto [desc, circuit, assignment] =
                    crypto3::prepare_component<component_type, field_type, hash_type, lambda, decltype(public_input),
                                               decltype(check_result), false>(
                        component, table, public_input, check_result,
                        crypto3::plonk_test_default_assigner<component_type, field_type>(), input, true,
                        blueprint::connectedness_check_type::type::STRONG);

                BOOST_REQUIRE(blueprint::satisfiability_checker<field_type>::is_satisfied(circuit, assignment));
#ifdef BLUEPRINT_PLACEHOLDER_PROOF_GEN_ENABLED
                BOOST_CHECK(
                    (crypto3::check_placeholder_proof<field_type, hash_type, lambda>(circuit, desc, assignment)));
#endif
            }
        }
    }

}    // namespace

BOOST_AUTO_TEST_SUITE(blueprint_plonk_test_suite)

BOOST_AUTO_TEST_CASE(blueprint_plonk_base_endo_scalar_mul) {
    check_endomorphism<nil::crypto3::algebra::curves::pallas>(
        {{0, 0x1dc4964fc611e14be71d819f97cebb3a93fe9d982804c69ede09869441f29474_cppui_modular255},
         {2, 0x244630a7ee5033da383b3677b4c5ca94a3ebe4156fc4fa4e08b35974929ca2c5_cppui_modular255},
         {0xfc93536cae0c612c18fbe5f6d8e8eef2_cppui_modular255,
          0x9b9b1fd1f7a3baaaa0bc2827918c54dcc41cf0f32d497294f4aaf6223217576_cppui_modular255},
         {0xffffffffffffffffffffffffffffffff_cppui_modular255,
          0x13287bcfd15924802bc9f74780ad2831dcc7e6637efd092f3194a72e3395ecfc_cppui_modular255}});
}

BOOST_AUTO_TEST_CASE(blueprint_plonk_base_endo_scalar_mul_vesta) {
    check_endomorphism<nil::crypto3::algebra::curves::vesta>(
        {{0, 0x1955abb8af556360261c069d1c8aeb8444bd73be7b3163adbe2e2610a9922c78_cppui_modular255},
         {2, 0x0688e1356487a8eef97130c0c4e039d4279de7ec43843264a080c752ab93e1c0_cppui_modular255},
         {0xfc93536cae0c612c18fbe5f6d8e8eef2_cppui_modular255,
          0x004638173549a4c55a118327904b54e5f6f6314225c8c862f5afa2506c77ac65_cppui_modular255},
         {0xffffffffffffffffffffffffffffffff_cppui_modular255,
          0x3333b711bc325a9f0c7f340f5325af965b1fee4985c360c9cc2e72d1805cf7fa_cppui_modular255}});
}

BOOST_AUTO_TEST_SUITE_END()
