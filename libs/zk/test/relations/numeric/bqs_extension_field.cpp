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

#define BOOST_TEST_MODULE bqs_extension_field_test
#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <cstddef>
#include <optional>
#include <stdexcept>

#include <nil/crypto3/algebra/fields/field_order.hpp>
#include <nil/crypto3/zk/snark/reductions/groth16_to_bqs/extension_field.hpp>

namespace {
    using extension = nil::crypto3::zk::snark::reductions::groth16_bqs_extension_field;
    using fp = extension::fp;
    using sextic = extension::sextic_type;
    using native = extension::native_type;
    using chart = extension::chart;

    const sextic alpha {{2, 3}, {5, 7}, {11, 13}};
    const sextic beta {{17, 19}, {23, 29}, {31, 37}};

    // Equality in the quotient is cross multiplication of the two native Fp6 coefficients.
    void check_class(const fp::witness_type &w, const extension::element &slots, const native &expected) {
        const auto actual = extension::representative(w, slots);
        BOOST_REQUIRE(!expected.is_zero());
        BOOST_CHECK(actual.data[0] * expected.data[1] == expected.data[0] * actual.data[1]);
    }

    // Count nonzero coefficients after combining repeated indices within each sparse form.
    std::size_t nonzero_coefficients(const fp::system_type &system) {
        using form = fp::system_type::linear_combination_type;
        const auto count = [](const form &raw) {
            const form combined(raw.terms);
            return std::count_if(
                combined.begin(), combined.end(), [](const auto &term) { return !term.coeff.is_zero(); });
        };
        std::size_t total = 0;
        for (const auto &row : system.constraints) {
            total += count(row.c);
            for (const auto &[left, right] : row.products) {
                total += count(left) + count(right);
            }
        }
        return total;
    }

    void report_dimensions(const char *name, const fp::system_type &system, std::size_t input_bits) {
        BOOST_TEST_MESSAGE(name << ": " << system.unknowns - input_bits << " new bits, " << system.num_constraints()
                                << " rows, widest " << system.max_products_per_constraint() << " products, "
                                << nonzero_coefficients(system) << " nonzero coefficients");
    }
}    // namespace

BOOST_AUTO_TEST_CASE(finite_products_and_squares_bind_native_classes) {
    const native a(alpha, sextic::one()), b(beta, sextic::one());
    const fp::integer_type p = nil::crypto3::algebra::fields::field_characteristic<extension::base_type::field_type>();
    for (const bool squaring : {false, true}) {
        fp::system_type system;
        const auto x = extension::reserve(system);
        const auto y = squaring ? x : extension::reserve(system);
        const auto inputs = system.unknowns;
        const auto op = squaring ? extension::square(system, x) : extension::multiply(system, x, y);
        BOOST_REQUIRE(op.result);
        BOOST_CHECK_EQUAL(op.checks.equations.size(), 6U);
        BOOST_CHECK_LE(system.max_products_per_constraint(), 2047U);
        report_dimensions(squaring ? "Square" : "Product", system, inputs);

        auto w = fp::make_witness(system);
        extension::assign(w, x, a);
        const auto unscaled = w;
        extension::assign(w, x, a * native(beta));
        BOOST_CHECK(w == unscaled);
        for (std::size_t i = 0; i < 6; ++i) {
            BOOST_CHECK_EQUAL(x[i].read(w), extension::fp2::as_integer(alpha.data[i / 2].data[i % 2]));
        }
        if (!squaring) {
            extension::assign(w, y, b * native(alpha));
        }
        x[0].write(w, p + 2);    // An internal coefficient can represent 2 with a different bit pattern.
        extension::assign(w, op);
        BOOST_REQUIRE(system.is_satisfied(w));
        check_class(w, op.result, squaring ? a.squared() : a * b);

        const auto slot = (*op.result)[5].first;
        w[slot] = fp::scalar_type::one() - w[slot];
        BOOST_CHECK(!system.is_satisfied(w));
        BOOST_CHECK_THROW(fp::assign(w, op.checks), std::invalid_argument);

        // An inverse pair has no finite output. For the square, zero represents omega and omega^2 is in Fp6.
        w = fp::make_witness(system);
        if (!squaring) {
            extension::assign(w, x, a);
            extension::assign(w, y, a.inversed());
        }
        const auto before = w;
        BOOST_CHECK_THROW(extension::assign(w, op), std::invalid_argument);
        BOOST_CHECK(w == before);
        BOOST_CHECK(!system.is_satisfied(w));
    }
}

BOOST_AUTO_TEST_CASE(frobenius_and_inversion_match_native_representatives) {
    const native a(alpha, beta);
    for (unsigned k = 0; k <= 12; ++k) {
        fp::system_type system;
        const auto x = extension::reserve(system);
        const auto inputs = system.unknowns;
        const auto op = k == 6 ? extension::inverse(system, x) : extension::frobenius(system, x, k);
        auto w = fp::make_witness(system);
        extension::assign(w, x, a);
        extension::assign(w, op);
        BOOST_REQUIRE(system.is_satisfied(w));
        check_class(w, op.result, a.Frobenius_map(k));
        if (k == 6) {
            check_class(w, op.result, a.inversed());
            report_dimensions("Inverse", system, inputs);
        }
        if (k % 12 == 0) {
            BOOST_CHECK(op.result == x);
            BOOST_CHECK_EQUAL(system.num_constraints(), 0U);
        }
        if (k == 1) {
            report_dimensions("Frobenius p", system, inputs);
            for (std::size_t i = 0; i < 6; ++i) {
                const auto slot = (*op.result)[i].first;
                const auto original = w[slot];
                w[slot] = fp::scalar_type::one() - original;
                BOOST_CHECK(!system.is_satisfied(w));
                w[slot] = original;
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(identity_chart_binds_inverse_pairs_and_reuses_neutral_factors) {
    fp::system_type system;
    const auto x = extension::reserve(system), y = extension::reserve(system);
    const auto inputs = system.unknowns;
    const extension::element identity = std::nullopt;
    const auto left = extension::multiply(system, identity, x), right = extension::multiply(system, x, identity);
    BOOST_CHECK(left.result == x && right.result == x);
    BOOST_CHECK(!extension::square(system, identity).result);
    BOOST_CHECK(!extension::inverse(system, identity).result);
    BOOST_CHECK(!extension::frobenius(system, identity, 3).result);
    BOOST_CHECK_THROW(extension::multiply(system, x, identity, chart::identity), std::invalid_argument);
    BOOST_CHECK_EQUAL(system.unknowns, inputs);
    BOOST_CHECK_EQUAL(system.num_constraints(), 0U);

    const auto product = extension::multiply(system, x, y, chart::identity);
    BOOST_REQUIRE(!product.result);
    report_dimensions("Identity product", system, inputs);
    auto w = fp::make_witness(system);
    extension::assign(w, identity, native(beta));
    const native a(alpha, beta);
    extension::assign(w, x, a);
    extension::assign(w, y, a.inversed());
    extension::assign(w, product);
    BOOST_REQUIRE(system.is_satisfied(w));
    check_class(w, product.result, a * a.inversed());

    const auto before = w;
    BOOST_CHECK_THROW(extension::assign(w, identity, native::zero()), std::invalid_argument);
    BOOST_CHECK_THROW(extension::assign(w, x, native::one()), std::invalid_argument);
    BOOST_CHECK_THROW(extension::assign(w, identity, a), std::invalid_argument);
    BOOST_CHECK(w == before);
    extension::assign(w, y, a);
    BOOST_CHECK_THROW(extension::assign(w, product), std::invalid_argument);
    BOOST_CHECK(!system.is_satisfied(w));

    // The finite zero coordinate is an element of order two.
    const native omega(sextic::zero(), sextic::one());
    extension::assign(w, x, omega);
    extension::assign(w, y, omega);
    extension::assign(w, product);
    BOOST_REQUIRE(system.is_satisfied(w));
    check_class(w, x, omega);
    check_class(w, product.result, omega.squared());
}
