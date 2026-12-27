//---------------------------------------------------------------------------//
// Copyright (c) 2021 Mikhail Komarov <nemo@nil.foundation>
// Copyright (c) 2021 Ilias Khairullin <ilias@nil.foundation>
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

#define BOOST_TEST_MODULE algebraic_engine_test

#include <sstream>

#include <boost/random/seed_seq.hpp>
#include <boost/test/unit_test.hpp>

#include <nil/crypto3/random/algebraic_random_device.hpp>
#include <nil/crypto3/random/algebraic_engine.hpp>

#include <nil/crypto3/algebra/curves/bls12.hpp>
#include <nil/crypto3/algebra/curves/mnt4.hpp>
#include <nil/crypto3/algebra/fields/babybear/base_field.hpp>

using namespace nil::crypto3;

template<typename T, typename Generator>
void check_generator_bounds() {
    using value_type = typename T::value_type;
    BOOST_CHECK(Generator::min() == value_type::zero());
    if constexpr (algebra::CurveGroup<T>) {
        BOOST_CHECK(Generator::max() == -value_type::one());
    } else {
        const auto maximum = Generator::max();
        for (std::size_t i = 0; i < T::arity; ++i) {
            BOOST_CHECK(maximum.coordinate(i).to_integral() == T::modulus - 1);
        }
    }
}

template<typename T>
void test_uniform_random_bit_generator() {
    using generator_type = random::algebraic_random_device<T>;
    check_generator_bounds<T, generator_type>();
    generator_type device;
    const auto value = device();
    if constexpr (algebra::CurveGroup<T>) {
        BOOST_CHECK(value.is_well_formed());
    } else {
        for (std::size_t i = 0; i < T::arity; ++i) {
            BOOST_CHECK(value.coordinate(i).to_integral() < T::modulus);
        }
    }
}

template<typename T>
void test_random_number_engine() {
    using generator_type = random::algebraic_engine<T>;
    check_generator_bounds<T, generator_type>();
    generator_type engine;
    generator_type reference;
    BOOST_CHECK(engine == reference);

    engine();
    BOOST_CHECK(engine != reference);
    engine.seed();
    BOOST_CHECK(engine() == reference());

    engine.seed(37u);
    generator_type seeded(37u);
    BOOST_CHECK(engine == seeded);
    BOOST_CHECK(engine != reference);
    BOOST_CHECK(engine() == seeded());

    boost::random::seed_seq first_seed {11u, 13u};
    boost::random::seed_seq second_seed {11u, 13u};
    engine.seed(first_seed);
    generator_type from_sequence(second_seed);
    BOOST_CHECK(engine == from_sequence);
    BOOST_CHECK(engine != seeded);
    engine.discard(5);
    for (std::size_t i = 0; i < 5; ++i) {
        from_sequence();
    }
    BOOST_CHECK(engine == from_sequence);
    BOOST_CHECK(engine() == from_sequence());

    std::stringstream state;
    state << engine << '\n' << '#';
    BOOST_REQUIRE(state);
    state >> reference;
    BOOST_REQUIRE(state);
    BOOST_CHECK_EQUAL(state.peek(), '#');
    BOOST_CHECK(engine == reference);
    BOOST_CHECK(engine() == reference());
}

BOOST_AUTO_TEST_SUITE(algebraic_random_device_interface_tests)

BOOST_AUTO_TEST_CASE(mnt4_test) {
    using curve_type = algebra::curves::mnt4<298>;
    using scalar_field_type = typename curve_type::scalar_field_type;

    test_uniform_random_bit_generator<scalar_field_type>();
    test_uniform_random_bit_generator<typename curve_type::g1_type<>::field_type>();
    test_uniform_random_bit_generator<typename curve_type::g2_type<>::field_type>();
    test_uniform_random_bit_generator<typename curve_type::g1_type<>>();
    test_uniform_random_bit_generator<typename curve_type::g2_type<>>();
}

BOOST_AUTO_TEST_CASE(bls12_381_test) {
    using curve_type = algebra::curves::bls12<381>;
    using scalar_field_type = typename curve_type::scalar_field_type;

    test_uniform_random_bit_generator<scalar_field_type>();
    test_uniform_random_bit_generator<typename curve_type::g1_type<>::field_type>();
    test_uniform_random_bit_generator<typename curve_type::g2_type<>::field_type>();
    test_uniform_random_bit_generator<typename curve_type::g1_type<>>();
    test_uniform_random_bit_generator<typename curve_type::g2_type<>>();
}

BOOST_AUTO_TEST_CASE(babybear_extensions) {
    test_uniform_random_bit_generator<algebra::fields::babybear_fp4>();
    test_uniform_random_bit_generator<algebra::fields::babybear_fp8>();
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(algebraic_engine_interface_tests)

BOOST_AUTO_TEST_CASE(mnt4_test) {
    using curve_type = algebra::curves::mnt4<298>;
    using scalar_field_type = typename curve_type::scalar_field_type;

    test_random_number_engine<scalar_field_type>();
    test_random_number_engine<typename curve_type::g1_type<>::field_type>();
    test_random_number_engine<typename curve_type::g2_type<>::field_type>();
    test_random_number_engine<typename curve_type::g1_type<>>();
    test_random_number_engine<typename curve_type::g2_type<>>();
}

BOOST_AUTO_TEST_CASE(bls12_381_test) {
    using curve_type = algebra::curves::bls12<381>;
    using scalar_field_type = typename curve_type::scalar_field_type;

    test_random_number_engine<scalar_field_type>();
    test_random_number_engine<typename curve_type::g1_type<>::field_type>();
    test_random_number_engine<typename curve_type::g2_type<>::field_type>();
    test_random_number_engine<typename curve_type::g1_type<>>();
    test_random_number_engine<typename curve_type::g2_type<>>();
}

BOOST_AUTO_TEST_CASE(babybear_extensions) {
    test_random_number_engine<algebra::fields::babybear_fp4>();
    test_random_number_engine<algebra::fields::babybear_fp8>();

    random::algebraic_engine<algebra::fields::babybear> base(17u);
    random::algebraic_engine<algebra::fields::babybear_fp8> extension(17u);
    const auto value = extension();
    for (std::size_t i = 0; i < algebra::fields::babybear_fp8::arity; ++i) {
        BOOST_CHECK_EQUAL(value.coordinate(i), base());
    }
}

BOOST_AUTO_TEST_SUITE_END()
