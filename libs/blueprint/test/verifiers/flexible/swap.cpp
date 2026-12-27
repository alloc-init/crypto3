//---------------------------------------------------------------------------//
// Copyright (c) 2024 Elena Tatuzova <d.tabalin@nil.foundation>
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

#define BOOST_TEST_MODULE blueprint_verifiers_placeholder_swap_test

#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/fields/bls12/scalar_field.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/bls12.hpp>
#include <nil/crypto3/algebra/curves/vesta.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/vesta.hpp>
#include <nil/crypto3/algebra/curves/pallas.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/pallas.hpp>
#include <nil/crypto3/zk/snark/arithmetization/plonk/padding.hpp>
#include <nil/crypto3/zk/snark/arithmetization/plonk/params.hpp>

#include <nil/crypto3/hash/keccak.hpp>
#include <nil/crypto3/random/algebraic_engine.hpp>

#include <nil/blueprint/blueprint/plonk/assignment.hpp>
#include <nil/blueprint/blueprint/plonk/circuit.hpp>
#include <nil/blueprint/components/systems/snark/plonk/verifier/colinear_checks.hpp>
#include <nil/blueprint/components/systems/snark/plonk/verifier/swap.hpp>
#include <nil/blueprint/components/systems/snark/plonk/verifier/x_index.hpp>
#include <nil/blueprint/utils/satisfiability_check.hpp>

#include "../../test_plonk_component.hpp"

using namespace nil;

template<typename BlueprintFieldType, std::size_t WitnessColumns>
void test_swap(const std::array<typename BlueprintFieldType::value_type, 3> &input) {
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

    using component_type = blueprint::components::swap<ArithmetizationType, BlueprintFieldType>;

    typename component_type::input_type instance_input;
    instance_input.inp[0] = var(0, 0, false, var::column_type::public_input);
    instance_input.inp[1] = var(0, 1, false, var::column_type::public_input);
    instance_input.inp[2] = var(0, 2, false, var::column_type::public_input);

    std::vector<value_type> public_input;
    public_input.push_back(input[0]);
    public_input.push_back(input[1]);
    public_input.push_back(input[2]);

    auto result_check = [&public_input](AssignmentType &assignment, typename component_type::result_type &real_res) {
        if (public_input[0] == 0) {
            BOOST_REQUIRE(var_value(assignment, real_res.output[0]) == public_input[1]);
            BOOST_REQUIRE(var_value(assignment, real_res.output[1]) == public_input[2]);
        } else {
            BOOST_REQUIRE(var_value(assignment, real_res.output[0]) == public_input[2]);
            BOOST_REQUIRE(var_value(assignment, real_res.output[1]) == public_input[1]);
        }
    };

    std::array<std::uint32_t, WitnessColumns> witnesses;
    for (std::uint32_t i = 0; i < WitnessColumns; i++) {
        witnesses[i] = i;
    }

    component_type component_instance =
        component_type(witnesses, std::array<std::uint32_t, 1> {0}, std::array<std::uint32_t, 1> {0});
    nil::crypto3::test_component<component_type, BlueprintFieldType, hash_type, Lambda>(
        component_instance, desc, public_input, result_check, instance_input,
        nil::blueprint::connectedness_check_type::type::STRONG);
}

template<typename BlueprintFieldType, std::size_t WitnessAmount, std::size_t RandomTestsAmount>
void swap_tests() {
    static boost::random::mt19937 seed_seq;
    static nil::crypto3::random::algebraic_engine<BlueprintFieldType> generate_random(seed_seq);
    boost::random::uniform_int_distribution<> t_dist(0, 1);

    for (std::size_t i = 0; i < RandomTestsAmount; i++) {
        test_swap<BlueprintFieldType, WitnessAmount>({t_dist(seed_seq), generate_random(), generate_random()});
    }
}

constexpr static const std::size_t random_tests_amount = 10;

template<typename Layout, typename FoldLayout>
void check_verifier_layout() {
    using field = crypto3::algebra::curves::pallas::base_field_type;
    using system = crypto3::zk::snark::plonk_constraint_system<field>;
    using swap_type = blueprint::components::plonk_swap<field, Layout>;
    using index_type = blueprint::components::plonk_x_index<field, Layout>;
    using fold_type = blueprint::components::plonk_colinear_checks<field, FoldLayout>;
    using var = typename index_type::var;

    constexpr std::array<std::uint32_t, 14> wires = {9, 3, 5, 1, 0, 7, 6, 12, 4, 8, 2, 10, 11, 13};
    const swap_type swapper(wires);
    const index_type index(wires, 2, 7);
    const fold_type fold(wires, 3);
    BOOST_REQUIRE_EQUAL(swapper.witness_amount(), Layout::is_fixed ? 5 : wires.size());
    BOOST_REQUIRE_EQUAL(index.witness_amount(), Layout::is_fixed ? 5 : wires.size());
    BOOST_REQUIRE_EQUAL(fold.witness_amount(), FoldLayout::is_fixed ? 9 : wires.size());
    BOOST_REQUIRE_EQUAL(index.rows_amount, Layout::is_fixed ? 2 : 1);
    BOOST_REQUIRE_EQUAL(fold.rows_amount, FoldLayout::is_fixed ? 3 : 2);
    BOOST_CHECK_EQUAL(index.rows_amount, index_type::get_rows_amount(wires.size(), 2));
    BOOST_CHECK_EQUAL(fold.rows_amount, fold_type::get_rows_amount(wires.size(), 3));

    const crypto3::zk::snark::plonk_table_description<field> desc(wires.size(), 1, 1, 3);
    blueprint::assignment<system> assignment(desc);
    blueprint::circuit<system> circuit;
    auto input = [&](std::size_t row, std::size_t value) {
        assignment.public_input(0, row) = value;
        return var(0, row, false, var::column_type::public_input);
    };
    const auto one = input(0, 1), zero = input(1, 0), x = input(2, 49), seven = input(3, 7);
    const auto eight = input(4, 8), six = input(5, 6);
    const typename index_type::input_type bits {x, {one, zero}};
    constexpr std::size_t start = 2;
    blueprint::components::generate_circuit(index, circuit, assignment, bits, start);
    const auto sign = blueprint::components::generate_assignments(index, assignment, bits, start).b0;
    BOOST_CHECK_EQUAL(var_value(assignment, sign), 1);

    const typename swap_type::input_type pair {{sign, six, eight}};
    const auto swap_start = start + index.rows_amount;
    blueprint::components::generate_circuit(swapper, circuit, assignment, pair, swap_start);
    const auto result = blueprint::components::generate_assignments(swapper, assignment, pair, swap_start);
    BOOST_CHECK_EQUAL(result.output[0].index, wires[3]);
    BOOST_CHECK_EQUAL(var_value(assignment, result.output[0]), 8);
    BOOST_CHECK_EQUAL(var_value(assignment, result.output[1]), 6);

    // The first fold averages 8 and 6. The two remaining folds preserve 7.
    typename fold_type::input_type folds(3);
    folds.x = input(7, 49);
    folds.bs = {sign, one, one, one};
    folds.ys = {result.output[0], result.output[1], seven, seven, seven, seven, seven, seven};
    folds.alphas = {input(6, 0), one, one};
    const auto fold_start = swap_start + swapper.rows_amount;
    blueprint::components::generate_circuit(fold, circuit, assignment, folds, fold_start);
    blueprint::components::generate_assignments(fold, assignment, folds, fold_start);
    crypto3::zk::snark::basic_padding(assignment);
    const auto satisfied = [&] {
        return blueprint::satisfiability_checker<field>::is_satisfied(circuit, assignment, {.thread_pool_size = 1});
    };
    BOOST_REQUIRE(satisfied());

    // Changing only the expected x must break its copy constraint, including at a row boundary.
    assignment.public_input(0, 2) += 1;
    BOOST_CHECK(!satisfied());
    assignment.public_input(0, 2) -= 1;
    // Keep all copies consistent while changing the first challenge to check the first gate on the row.
    assignment.public_input(0, 6) += 1;
    assignment.witness(wires[4], fold_start) += 1;
    BOOST_CHECK(!satisfied());
}

BOOST_AUTO_TEST_SUITE(blueprint_plonk_test_suite)

BOOST_AUTO_TEST_CASE(verifier_witness_layouts) {
    using namespace blueprint::witness_layout;
    using field = crypto3::algebra::curves::pallas::base_field_type;
    using index = blueprint::components::plonk_x_index<field, fixed<5>>;
    using fold = blueprint::components::plonk_colinear_checks<field, fixed<9>>;
    using swapper = blueprint::components::plonk_swap<field, fixed<5>>;
    BOOST_CHECK(index::get_manifest().check_manifest(5, 1, true));
    BOOST_CHECK(!index::get_manifest().check_manifest(14, 1, true));
    BOOST_CHECK(fold::get_manifest().check_manifest(9, 0, true));
    BOOST_CHECK(!fold::get_manifest().check_manifest(14, 0, true));
    BOOST_CHECK(swapper::get_manifest().check_manifest(5, 0, true));
    using flexible_fold = blueprint::components::plonk_colinear_checks<field>;
    auto fixed_gates = fold::get_gate_manifest(9, 3);
    fixed_gates.merge_with(fold::get_gate_manifest(14, 3));
    BOOST_CHECK_EQUAL(fixed_gates.get_gates_amount(), 1);
    auto flexible_gates = flexible_fold::get_gate_manifest(9, 3);
    flexible_gates.merge_with(flexible_fold::get_gate_manifest(14, 3));
    BOOST_CHECK_EQUAL(flexible_gates.get_gates_amount(), 2);
    BOOST_CHECK_EQUAL(fold::get_gate_manifest(9, 0).get_gates_amount(), 0);
    BOOST_CHECK_THROW(index::get_rows_amount(4, 2), std::invalid_argument);
    BOOST_CHECK_THROW(fold::get_gate_manifest(8, 3), std::invalid_argument);
    BOOST_CHECK_THROW(swapper::get_rows_amount(4), std::invalid_argument);
    check_verifier_layout<fixed<5>, fixed<9>>();
    check_verifier_layout<flexible, flexible>();
}

BOOST_AUTO_TEST_CASE(blueprint_plonk_test_vesta) {
    using field_type = typename crypto3::algebra::curves::vesta::base_field_type;

    swap_tests<field_type, 5, random_tests_amount>();
}

BOOST_AUTO_TEST_CASE(blueprint_plonk_test_pallas) {
    using field_type = typename crypto3::algebra::curves::pallas::base_field_type;

    swap_tests<field_type, 9, random_tests_amount>();
}

BOOST_AUTO_TEST_CASE(blueprint_plonk_test_bls12) {
    using field_type = typename crypto3::algebra::fields::bls12_fr<381>;

    swap_tests<field_type, 13, random_tests_amount>();
}

BOOST_AUTO_TEST_SUITE_END()
