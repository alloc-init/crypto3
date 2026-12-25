//---------------------------------------------------------------------------//
// Copyright (c) 2021-2022 Mikhail Komarov <nemo@nil.foundation>
// Copyright (c) 2021-2022 Nikita Kaskov <nbering@nil.foundation>
// Copyright (c) 2022 Alisa Cherniaeva <a.cherniaeva@nil.foundation>
// Copyright (c) 2024 Antoine Cyr <antoinecyr@nil.foundation>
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

#define BOOST_TEST_MODULE bbf_plonk_poseidon_test

#include <algorithm>
#include <array>
#include <cstdint>
#include <numeric>
#include <stdexcept>
#include <vector>
#include <boost/random/mersenne_twister.hpp>
#include <boost/test/unit_test.hpp>

#include <nil/blueprint/bbf/circuit_builder.hpp>
#include <nil/blueprint/bbf/components/hashes/poseidon/plonk/poseidon.hpp>

#include <nil/crypto3/algebra/curves/alt_bn128.hpp>
#include <nil/crypto3/algebra/curves/pallas.hpp>
#include <nil/crypto3/algebra/curves/vesta.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/alt_bn128.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/pallas.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/vesta.hpp>
#include <nil/crypto3/hash/algorithm/hash.hpp>
#include <nil/crypto3/hash/poseidon.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_byte_policy.hpp>
#include <nil/crypto3/random/algebraic_engine.hpp>

#include "../hashes/plonk/pasta_poseidon_reference.hpp"

using namespace nil;
using namespace nil::blueprint;

template<typename FieldType, typename Reference>
void test_poseidon(Reference reference) {
    using value_type = typename FieldType::value_type;
    using state_type = std::array<value_type, 3>;
    using component = bbf::components::poseidon<FieldType, bbf::GenerationStage::assignment>;
    bbf::circuit_builder<FieldType, bbf::components::poseidon> builder;

    const auto check = [&](const state_type &state, bool check_mutation = false) {
        typename component::input_type input;
        input.state.assign(state.begin(), state.end());
        auto [assignment, result, description] = builder.assign(input);
        BOOST_REQUIRE(builder.is_satisfied(assignment));
        const auto expected = reference(state);
        for (std::size_t i = 0; i < state.size(); ++i) {
            BOOST_TEST_CONTEXT("lane " << i) {
                BOOST_CHECK_EQUAL(result.input[i], state[i]);
                BOOST_CHECK_EQUAL(result.res[i], expected[i]);
            }
        }
        if (check_mutation) {
            assignment.witness(0, 1) += value_type(1);
            BOOST_CHECK(!builder.is_satisfied(assignment));
        }
    };

    check({0, 1, 1});
    check({0, 0, 0});
    check({1, 2, 3}, true);
    check({-1, -1, -1});
    const value_type large = 0x3FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF_cppui_modular256;
    check({large, large, large});

    crypto3::random::algebraic_engine<FieldType> generate;
    boost::random::mt19937 seed;
    generate.seed(seed);
    for (std::size_t i = 0; i < 10; ++i) {
        check({generate(), generate(), generate()});
    }
}

BOOST_AUTO_TEST_SUITE(blueprint_plonk_poseidon_test_suite)

BOOST_AUTO_TEST_CASE(blueprint_plonk_poseidon_test_vesta) {
    using field = crypto3::algebra::curves::vesta::base_field_type;
    test_poseidon<field>(::nil::blueprint::test::calculate_expected_poseidon<field>);
}

BOOST_AUTO_TEST_CASE(blueprint_plonk_poseidon_test_pallas) {
    using field = crypto3::algebra::curves::pallas::base_field_type;
    test_poseidon<field>(::nil::blueprint::test::calculate_expected_poseidon<field>);
}

BOOST_AUTO_TEST_CASE(blueprint_plonk_poseidon_test_alt_bn128) {
    using field = crypto3::algebra::curves::alt_bn128<254>::scalar_field_type;
    using policy = crypto3::hashes::detail::poseidon1_policy<field, 128, 2>;
    test_poseidon<field>([](policy::state_type state) {
        crypto3::hashes::detail::poseidon1_permutation<policy>::permute(state);
        return state;
    });
}

namespace {
    using byte_policy = bbf::nil_byte_policy;

    template<typename Field, bbf::GenerationStage stage>
    using wide_permutation = bbf::components::poseidon<Field, stage, byte_policy::permutation_policy>;

    template<typename Field, bbf::GenerationStage stage>
    using byte_hash = bbf::components::poseidon<Field, stage, byte_policy>;

    template<typename Field, bbf::GenerationStage stage>
    using fixed_permutation =
        bbf::components::poseidon<Field, stage, crypto3::hashes::detail::poseidon1_policy<Field, 128, 2>,
                                  witness_layout::fixed<6>>;

    template<typename Field, bbf::GenerationStage stage>
    using packed_byte_hash = bbf::components::poseidon<Field, stage, byte_policy, witness_layout::flexible>;
}    // namespace

BOOST_AUTO_TEST_CASE(blueprint_poseidon_layouts) {
    using field = byte_policy::field_type;
    constexpr auto stage = bbf::GenerationStage::assignment;
    using fixed = fixed_permutation<field, stage>;
    using packed = packed_byte_hash<field, stage>;
    using pallas = crypto3::algebra::curves::pallas::base_field_type;
    using fixed_pasta =
        bbf::components::poseidon<pallas, stage, bbf::components::detail::default_poseidon_policy<pallas>,
                                  witness_layout::fixed<6>>;
    static_assert(fixed_pasta::get_minimal_requirements().constants == 0);
    static_assert(bbf::components::poseidon<field, stage>::get_minimal_requirements().witnesses == 10);
    static_assert(fixed::get_minimal_requirements().witnesses == 6);
    static_assert(byte_hash<field, stage>::witness_columns == 34);
    static_assert(byte_hash<field, stage>::constant_columns == 17);
    static_assert(packed::constant_columns == 0);

    bbf::circuit_builder<field, fixed_permutation> fixed_builder;
    auto [table, result, desc] = fixed_builder.assign({{1, 2, 3}});
    BOOST_REQUIRE(fixed_builder.is_satisfied(table));
    using policy = crypto3::hashes::detail::poseidon1_policy<field, 128, 2>;
    policy::state_type expected = {1, 2, 3};
    crypto3::hashes::poseidon<policy>::permutation_type::permute(expected);
    BOOST_CHECK_EQUAL_COLLECTIONS(std::begin(result.res), std::end(result.res), expected.begin(), expected.end());

    const std::vector<std::uint8_t> bytes = {1, 2, 3};
    const byte_policy::digest_type digest = crypto3::hash<crypto3::hashes::poseidon<byte_policy>>(bytes);
    packed::input_type input;
    input.payload.assign(bytes.begin(), bytes.end());
    std::copy(digest.begin(), digest.end(), input.output.begin());
    bbf::circuit_builder<field, packed_byte_hash, std::size_t> builder(bytes.size());
    auto [assignment, component, description] = builder.assign(input);
    BOOST_REQUIRE(builder.is_satisfied(assignment));
    BOOST_CHECK_EQUAL_COLLECTIONS(component.digest.begin(), component.digest.end(), input.output.begin(),
                                  input.output.end());
}

BOOST_AUTO_TEST_CASE(blueprint_poseidon_wide_permutation) {
    using field = byte_policy::field_type;
    using policy = byte_policy::permutation_policy;
    using component = wide_permutation<field, bbf::GenerationStage::assignment>;
    policy::state_type expected;
    std::iota(expected.begin(), expected.end(), 1);
    component::input_type input;
    input.state.assign(expected.begin(), expected.end());
    crypto3::hashes::poseidon<policy>::permutation_type::permute(expected);

    bbf::circuit_builder<field, wide_permutation> builder;
    auto [assignment, result, description] = builder.assign(input);
    BOOST_REQUIRE(builder.is_satisfied(assignment));
    for (std::size_t i = 0; i < expected.size(); ++i) {
        BOOST_CHECK_EQUAL(result.res[i], expected[i]);
    }
    assignment.witness(policy::state_words, 0) += 1;
    BOOST_CHECK(!builder.is_satisfied(assignment));

    input.state.pop_back();
    component::context_type ctx(assignment, component::get_minimal_requirements().rows);
    BOOST_CHECK_THROW(component(ctx, input), std::invalid_argument);
    BOOST_CHECK_THROW(builder.assign(input), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(blueprint_poseidon_byte_policy) {
    using field = byte_policy::field_type;
    using hash = crypto3::hashes::poseidon<byte_policy>;
    using component = byte_hash<field, bbf::GenerationStage::assignment>;
    for (std::size_t size : {0, 2, 31, 32, 496, 497, 961, 962}) {
        BOOST_TEST_CONTEXT("payload size " << size) {
            std::vector<std::uint8_t> bytes(size);
            std::iota(bytes.begin(), bytes.end(), 1);
            const hash::digest_type expected = crypto3::hash<hash>(bytes);
            component::input_type input;
            input.payload.assign(bytes.begin(), bytes.end());
            std::copy(expected.begin(), expected.end(), input.output.begin());
            bbf::circuit_builder<field, byte_hash, std::size_t> builder(size);
            auto [assignment, result, description] = builder.assign(input);
            BOOST_REQUIRE(builder.is_satisfied(assignment));
            BOOST_CHECK_EQUAL_COLLECTIONS(result.digest.begin(), result.digest.end(), input.output.begin(),
                                          input.output.end());
            if (size == 2) {
                // This preserves the packed field word. The byte range check must still reject it.
                input.payload[0] -= 1;
                input.payload[1] += 256;
                auto [invalid, ignored, desc] = builder.assign(input);
                BOOST_CHECK(!builder.is_satisfied(invalid));
            }
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()
