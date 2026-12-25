//---------------------------------------------------------------------------//
// Copyright (c) 2024 Polina Chernyshova <pockvokhbtra@nil.foundation>
// Copyright (c) 2024 Alexey Yashunsky <a.yashunsky@nil.foundation>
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

#define BOOST_TEST_MODULE bbf_multiplication_test

#include <boost/test/unit_test.hpp>
#include <nil/blueprint/bbf/circuit_builder.hpp>
#include <nil/blueprint/bbf/components/algebra/fields/non_native/multiplication.hpp>
#include <nil/crypto3/algebra/curves/pallas.hpp>
#include <nil/crypto3/algebra/curves/secp_k1.hpp>
#include <nil/crypto3/algebra/curves/vesta.hpp>
#include <nil/crypto3/algebra/fields/babybear/base_field.hpp>
#include <nil/crypto3/algebra/fields/goldilocks.hpp>
#include <nil/crypto3/random/algebraic_engine.hpp>

using namespace nil;
using namespace nil::blueprint;

template<typename NonNativeFieldType, typename Layout>
struct multiplication_test {
    using integer = boost::multiprecision::number<
        boost::multiprecision::backends::cpp_int_modular_backend<2 * NonNativeFieldType::modulus_bits>>;
    template<typename Field, bbf::GenerationStage stage>
    using component = bbf::components::multiplication<Field, stage, NonNativeFieldType, Layout>;
};

template<typename FieldType,
         typename NonNativeFieldType,
         std::size_t num_chunks,
         std::size_t bit_size_chunk,
         std::size_t RandomTestsAmount,
         bool valid = true>
void mult_tests() {
    using test = multiplication_test<NonNativeFieldType, witness_layout::flexible>;
    using component = typename test::template component<FieldType, bbf::GenerationStage::assignment>;
    using integer = typename test::integer;

    bbf::circuit_builder<FieldType, test::template component, std::size_t, std::size_t> builder(num_chunks,
                                                                                                bit_size_chunk);
    boost::random::mt19937 seed_seq;
    crypto3::random::algebraic_engine<NonNativeFieldType> generate_random(seed_seq);
    const integer mask = (integer(1) << bit_size_chunk) - 1;
    for (std::size_t i = 0; i < RandomTestsAmount; ++i) {
        const auto x = generate_random();
        const auto y = generate_random();
        integer a = x.to_integral(), b = y.to_integral(), p = NonNativeFieldType::modulus;
        integer pp = (integer(1) << (num_chunks * bit_size_chunk)) - p;
        if constexpr (!valid) {
            --pp;
        }

        typename component::input_type input;
        input.zero = 0;
        for (std::size_t j = 0; j < num_chunks; ++j) {
            input.x.emplace_back(a & mask);
            input.y.emplace_back(b & mask);
            input.p.emplace_back(p & mask);
            input.pp.emplace_back(pp & mask);
            a >>= bit_size_chunk;
            b >>= bit_size_chunk;
            p >>= bit_size_chunk;
            pp >>= bit_size_chunk;
        }

        auto [assignment, product, desc] = builder.assign(input);
        BOOST_REQUIRE_EQUAL(builder.is_satisfied(assignment), valid);
        if constexpr (valid) {
            integer expected = (x * y).to_integral();
            BOOST_REQUIRE_EQUAL(product.r.size(), num_chunks);
            for (const auto &chunk : product.r) {
                BOOST_CHECK(chunk == typename FieldType::value_type(expected & mask));
                expected >>= bit_size_chunk;
            }
        }
    }
}

template<typename Layout>
void check_multiplication_layout(std::size_t width) {
    using field = crypto3::algebra::curves::pallas::base_field_type;
    using foreign = crypto3::algebra::curves::vesta::base_field_type;
    using test = multiplication_test<foreign, Layout>;
    using component = typename test::template component<field, bbf::GenerationStage::assignment>;
    using builder = bbf::circuit_builder<field, test::template component, std::size_t, std::size_t>;
    const auto params = component::get_minimal_requirements(4, 64);
    BOOST_CHECK_THROW(builder(params.witnesses - 1, params.rows, 4, 64), std::out_of_range);
    builder circuit(18, params.rows, 4, 64);

    typename component::input_type input;
    input.x = {3, 0, 1, 0};
    input.y = {7, 0, 0, 0};
    input.zero = 0;
    using integer = typename test::integer;
    integer p = foreign::modulus, pp = (integer(1) << 256) - p;
    const integer mask = (integer(1) << 64) - 1;
    for (std::size_t i = 0; i < 4; ++i) {
        input.p.emplace_back(p & mask);
        input.pp.emplace_back(pp & mask);
        p >>= 64;
        pp >>= 64;
    }

    auto [assignment, result, desc] = circuit.assign(input);
    BOOST_REQUIRE(circuit.is_satisfied(assignment));
    BOOST_REQUIRE(result.r == std::vector<field::value_type>({21, 0, 7, 0}));
    // Each chunk occupies X, Y, PP, Q, R and P in order. R[2] is cell 16.
    BOOST_CHECK(assignment.witness(16 % width, 16 / width) == 7);
    if constexpr (Layout::is_fixed) {
        BOOST_CHECK_EQUAL(params.witnesses, Layout::witness_columns);
        BOOST_CHECK(assignment.witness(16, 0) == 0);
    }
    assignment.witness(4, 0) += 1;
    BOOST_CHECK(!circuit.is_satisfied(assignment));
    input.pp.pop_back();
    BOOST_CHECK_THROW(circuit.assign(input), std::invalid_argument);
}

constexpr static const std::size_t random_tests_amount = 5;

BOOST_AUTO_TEST_SUITE(blueprint_plonk_test_suite)

BOOST_AUTO_TEST_CASE(blueprint_plonk_bbf_multiplication_test) {
    using pallas_field_type = typename crypto3::algebra::curves::pallas::base_field_type;
    using vesta_field_type = typename crypto3::algebra::curves::vesta::base_field_type;
    using secp256k1_field_type = typename crypto3::algebra::curves::secp256k1::base_field_type;
    using crypto3::algebra::fields::babybear;
    using crypto3::algebra::fields::goldilocks;

    std::cout << "Scenario 1\n";
    mult_tests<pallas_field_type, vesta_field_type, 3, 96, random_tests_amount>();

    std::cout << "Scenario 2\n";
    mult_tests<pallas_field_type, vesta_field_type, 5, 64, random_tests_amount>();

    std::cout << "Scenario 3\n";
    mult_tests<vesta_field_type, pallas_field_type, 4, 65, random_tests_amount>();

    std::cout << "Scenario 4\n";
    mult_tests<vesta_field_type, pallas_field_type, 5, 63, random_tests_amount>();

    std::cout << "Scenario 5\n";
    mult_tests<goldilocks, secp256k1_field_type, 16, 29, random_tests_amount>();

    std::cout << "Scenario 6\n";
    mult_tests<babybear, secp256k1_field_type, 41, 12, random_tests_amount>();
}

BOOST_AUTO_TEST_CASE(blueprint_plonk_bbf_multiplication_test_to_fail) {
    using pallas_field_type = typename crypto3::algebra::curves::pallas::base_field_type;
    using secp256k1_field_type = typename crypto3::algebra::curves::secp256k1::base_field_type;
    using vesta_field_type = typename crypto3::algebra::curves::vesta::base_field_type;
    using crypto3::algebra::fields::babybear;
    using crypto3::algebra::fields::goldilocks;

    std::cout << "Scenario 1\n";
    mult_tests<pallas_field_type, vesta_field_type, 4, 64, random_tests_amount, false>();

    std::cout << "Scenario 2\n";
    mult_tests<pallas_field_type, vesta_field_type, 5, 64, random_tests_amount, false>();

    std::cout << "Scenario 3\n";
    mult_tests<vesta_field_type, pallas_field_type, 4, 65, random_tests_amount, false>();

    std::cout << "Scenario 4\n";
    mult_tests<vesta_field_type, pallas_field_type, 5, 63, random_tests_amount, false>();

    std::cout << "Scenario 5\n";
    mult_tests<goldilocks, secp256k1_field_type, 16, 29, random_tests_amount, false>();

    std::cout << "Scenario 6\n";
    mult_tests<babybear, secp256k1_field_type, 41, 12, random_tests_amount, false>();
}

BOOST_AUTO_TEST_CASE(blueprint_plonk_bbf_multiplication_layout_test) {
    check_multiplication_layout<witness_layout::flexible>(18);
    check_multiplication_layout<witness_layout::fixed<15>>(15);

    using narrow = bbf::components::multiplication<crypto3::algebra::curves::pallas::base_field_type,
                                                   bbf::GenerationStage::assignment,
                                                   crypto3::algebra::curves::vesta::base_field_type,
                                                   witness_layout::fixed<11>>;
    BOOST_CHECK_THROW(narrow::get_minimal_requirements(4, 64), std::invalid_argument);
    BOOST_CHECK_THROW(narrow::get_minimal_requirements(1, 64), std::invalid_argument);
    BOOST_CHECK_THROW(narrow::get_minimal_requirements(3, 0), std::invalid_argument);
    BOOST_CHECK_THROW(narrow::get_minimal_requirements(3, 127), std::invalid_argument);
}

BOOST_AUTO_TEST_SUITE_END()
