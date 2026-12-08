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

#define BOOST_TEST_MODULE bqs_fp2_test
#include <boost/test/unit_test.hpp>

#include <array>
#include <cstddef>
#include <stdexcept>
#include <utility>
#include <variant>

#include <nil/crypto3/zk/snark/reductions/groth16_to_bqs/fp2.hpp>
#include <nil/crypto3/algebra/curves/alt_bn128.hpp>
#include <nil/crypto3/algebra/fields/field_order.hpp>

namespace {
    using namespace nil::crypto3;
    using fp2 = zk::snark::reductions::r1cs_gg_ppzksnark_bqs_fp2;
    using fp = fp2::fp;
    using native = fp2::native_type;
    using base = native::underlying_type;

    // Reserve the native real and imaginary words before allocating their range witnesses.
    fp2::element input(fp::system_type &system) {
        const auto real = fp::reserve_word(system);
        const auto imag = fp::reserve_word(system);
        return {fp::constrain(system, real), fp::constrain(system, imag)};
    }

    // Compare the witness words separately against the two native Fp coefficients.
    void check_value(const fp::witness_type &w, const fp2::element &actual, const native &expected) {
        const fp::integer_type real(expected.data[0].to_integral().backend().to_cpp_int());
        const fp::integer_type imag(expected.data[1].to_integral().backend().to_cpp_int());
        BOOST_CHECK_EQUAL(actual.real.bits.read(w), real);
        BOOST_CHECK_EQUAL(actual.imag.bits.read(w), imag);
    }
}    // namespace

BOOST_AUTO_TEST_CASE(arithmetic_matches_native_fp2) {
    fp::system_type system;
    const auto a = input(system), b = input(system);
    const auto sum = fp2::add(system, a, b);
    const auto product = fp2::multiply(system, a, b);
    const auto square = fp2::square(system, a);
    const auto conjugate = fp2::conjugate(system, a);
    auto w = fp::make_witness(system);
    const base r(fp::scalar_field_type::modulus);
    const std::pair<native, native> cases[] = {{native::zero(), {2, 3}},
                                               {native::one(), {2, 3}},
                                               {{0, 1}, {0, 1}},
                                               {{2, 3}, {5, 7}},
                                               {{r, -base::one()}, {-base::one(), r + base::one()}}};
    for (const auto &[x, y] : cases) {
        fp2::assign(w, a, x);
        fp2::assign(w, b, y);
        for (const auto *op : {&sum, &product, &square, &conjugate}) {
            fp2::assign(w, *op);
        }
        BOOST_REQUIRE(system.is_satisfied(w));
        check_value(w, sum.result, x + y);
        check_value(w, product.result, x * y);
        check_value(w, square.result, x.squared());
        check_value(w, conjugate.result, x.Frobenius_map(1));
    }
}

BOOST_AUTO_TEST_CASE(product_binds_both_coefficients_and_intermediate_bits) {
    fp::system_type system;
    const auto a = input(system), b = input(system);
    const auto product = fp2::multiply(system, a, b);
    auto w = fp::make_witness(system);
    const native x(2, 3), y(5, 7);
    fp2::assign(w, a, x);
    fp2::assign(w, b, y);
    fp2::assign(w, product);
    BOOST_REQUIRE(system.is_satisfied(w));

    // Change each coefficient independently, then swap the pair. All coefficient range witnesses remain valid.
    const auto z = x * y;
    const native forgeries[] = {{z.data[1], z.data[1]}, {z.data[0], z.data[0]}, {z.data[1], z.data[0]}};
    for (const auto &forged : forgeries) {
        fp2::assign(w, product.result, forged);
        BOOST_CHECK(!system.is_satisfied(w));
    }

    fp2::assign(w, product);
    const auto &ac = std::get<fp::product_operation>(product.steps.front());
    auto &bit = w[ac.quotient.first];
    bit = fp::scalar_type::one() - bit;
    BOOST_CHECK(!system.is_satisfied(w));
}

BOOST_AUTO_TEST_CASE(public_multipliers_bind_each_coefficient) {
    using g2_params = algebra::curves::alt_bn128_254::g2_type<>::params_type;
    const base r(fp::scalar_field_type::modulus);
    const std::array<native, 2> factors {g2_params::twist, native(r, r + base::one())};
    const native x(3, 5);
    for (const auto &k : factors) {
        fp::system_type system;
        const auto a = input(system);
        const auto initial_bits = system.unknowns;
        const auto initial_rows = system.num_constraints();
        const auto fixed = fp2::constant(system, k);
        BOOST_CHECK_EQUAL(system.unknowns - initial_bits, 2 * fp::word_bits);
        BOOST_CHECK_EQUAL(system.num_constraints() - initial_rows, 2U);
        const auto product = fp2::multiply(system, a, fixed.result);
        auto w = fp::make_witness(system);
        fp2::assign(w, a, x);
        fp2::assign(w, fixed);
        fp2::assign(w, product);
        BOOST_REQUIRE(system.is_satisfied(w));
        check_value(w, product.result, x * k);

        // Recompute the entire product for the substituted multiplier. For (r, r+1), the replacements are 0 and 1.
        for (std::size_t j = 0; j < k.data.size(); ++j) {
            auto forged = k;
            forged.data[j] -= r;
            fp2::assign(w, fixed.result, forged);
            fp2::assign(w, product);
            BOOST_CHECK(!system.is_satisfied(w));
        }
    }
}

BOOST_AUTO_TEST_CASE(required_inverse_matches_native_and_excludes_zero) {
    fp::system_type system;
    const auto a = input(system);
    // A compiled statement can store every operation, including an inverse, by value in the same type.
    const fp2::operation inverse = fp2::inverse(system, a);
    auto w = fp::make_witness(system);
    const native cases[] = {{0, 1}, {3, 5}, {-base::one(), base(fp::scalar_field_type::modulus)}, native::one()};
    for (const auto &x : cases) {
        fp2::assign(w, a, x);
        fp2::assign(w, inverse);
        BOOST_REQUIRE(system.is_satisfied(w));
        check_value(w, inverse.result, x.inversed());
    }
    fp2::assign(w, a, native::zero());
    const auto before = w;
    BOOST_CHECK_THROW(fp2::assign(w, inverse), std::invalid_argument);
    BOOST_CHECK(w == before);

    // Keep the candidate norm inverse of one and recompute every other step for zero.
    // Only the required base-field inverse equation can reject this assignment.
    for (const auto &step : inverse.steps) {
        const auto *product = std::get_if<fp::product_operation>(&step);
        if (product && !product->right) {
            continue;
        }
        std::visit([&](const auto &op) { fp::assign(w, op); }, step);
    }
    BOOST_CHECK(!system.is_satisfied(w));
}

BOOST_AUTO_TEST_CASE(rejected_assignments_preserve_the_witness) {
    fp::system_type system;
    const auto a = input(system);
    auto short_input = fp::make_witness(system);
    short_input.pop_back();
    const auto before_input = short_input;
    BOOST_CHECK_THROW(fp2::assign(short_input, a, native(2, 3)), std::out_of_range);
    BOOST_CHECK(short_input == before_input);

    const auto b = input(system);
    const auto sum = fp2::add(system, a, b);
    auto w = fp::make_witness(system);
    fp2::assign(w, a, native(2, 3));
    fp2::assign(w, b, native(5, 7));
    w.pop_back();
    const auto before_sum = w;
    BOOST_CHECK_THROW(fp2::assign(w, sum), std::out_of_range);
    BOOST_CHECK(w == before_sum);

    // A malformed final operand must also fail before the real sum is written.
    w.push_back(fp::scalar_type::zero());
    b.imag.bits.write(w, algebra::fields::field_characteristic<base::field_type>());
    const auto before_invalid = w;
    BOOST_CHECK_THROW(fp2::assign(w, sum), std::invalid_argument);
    BOOST_CHECK(w == before_invalid);

    fp2::assign(w, b, native(5, 7));
    fp2::assign(w, sum);
    BOOST_CHECK(system.is_satisfied(w));
}
