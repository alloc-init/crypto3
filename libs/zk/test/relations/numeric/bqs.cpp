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

#define BOOST_TEST_MODULE bqs_test

#include <boost/test/unit_test.hpp>

#include <cstddef>
#include <initializer_list>
#include <limits>
#include <stdexcept>
#include <utility>
#include <vector>

#include <nil/crypto3/algebra/fields/alt_bn128/scalar_field.hpp>
#include <nil/crypto3/zk/snark/arithmetization/constraint_satisfaction_problems/bqs.hpp>
#include <nil/crypto3/zk/snark/arithmetization/constraint_satisfaction_problems/r1cs.hpp>

namespace {
    using field_type = nil::crypto3::algebra::fields::alt_bn128_scalar_field<254>;
    using value_type = field_type::value_type;
    using system_type = nil::crypto3::zk::snark::bqs_constraint_system<field_type>;
    using row_type = system_type::constraint_type;
    using variable_type = row_type::variable_type;
    using form_type = row_type::linear_combination_type;

    form_type raw_form(std::initializer_list<std::pair<std::size_t, int>> terms) {
        form_type form;
        for (const auto &[index, coefficient] : terms) {
            form.add_term(variable_type(index), value_type(coefficient));
        }
        return form;
    }

    row_type padding_row() {
        return {{row_type::product_type {}}, {}};
    }

    std::vector<value_type> boolean_witness(std::size_t unknowns, unsigned mask) {
        std::vector<value_type> witness {value_type::one()};
        for (std::size_t i = 0; i < unknowns; ++i) {
            witness.emplace_back((mask >> i) & 1U);
        }
        return witness;
    }
}    // namespace

BOOST_AUTO_TEST_SUITE(bqs_test_suite)

BOOST_AUTO_TEST_CASE(two_products_match_the_integer_truth_table_with_and_without_padding) {
    // x*y + z*1 = 1 + t. Both products contribute when all four bits are set.
    const row_type row {{{variable_type(1), variable_type(2)}, {variable_type(3), variable_type(0)}},
                        raw_form({{0, 1}, {4, 1}})};
    const system_type system {4, {row}};
    const system_type padded {4, {padding_row(), row, padding_row()}};
    BOOST_REQUIRE(system.is_valid());
    BOOST_REQUIRE(padded.is_valid());
    BOOST_CHECK_EQUAL(padded.num_variables(), 4U);
    BOOST_CHECK_EQUAL(padded.num_constraints(), 3U);
    BOOST_CHECK_EQUAL(padded.max_products_per_constraint(), 2U);

    for (unsigned mask = 0; mask < 16; ++mask) {
        const unsigned x = mask & 1U;
        const unsigned y = (mask >> 1) & 1U;
        const unsigned z = (mask >> 2) & 1U;
        const unsigned t = (mask >> 3) & 1U;
        const bool expected = x * y + z == 1 + t;
        const auto witness = boolean_witness(4, mask);
        BOOST_TEST_CONTEXT("assignment " << mask) {
            BOOST_CHECK_EQUAL(system.is_satisfied(witness), expected);
            BOOST_CHECK_EQUAL(padded.is_satisfied(witness), expected);
        }
    }
}

BOOST_AUTO_TEST_CASE(one_product_matches_r1cs_with_an_implicit_constant) {
    // (1 - x)*y = z, with x public and y,z auxiliary in the R1CS.
    const row_type row {{{raw_form({{0, 1}, {1, -1}}), variable_type(2)}}, variable_type(3)};
    const system_type bqs {3, {row}};
    using r1cs_form_type = nil::crypto3::math::linear_combination<variable_type>;
    nil::crypto3::zk::snark::r1cs_constraint_system<field_type> r1cs;
    r1cs.primary_input_size = 1;
    r1cs.auxiliary_input_size = 2;
    const r1cs_form_type one(variable_type(0));
    r1cs.add_constraint({one - variable_type(1), variable_type(2), variable_type(3)});
    BOOST_REQUIRE(r1cs.is_valid());
    BOOST_REQUIRE(bqs.is_valid());
    for (unsigned mask = 0; mask < 8; ++mask) {
        const auto w = boolean_witness(3, mask);
        BOOST_TEST_CONTEXT("assignment " << mask) {
            BOOST_CHECK_EQUAL(bqs.is_satisfied(w), r1cs.is_satisfied({w[1]}, {w[2], w[3]}));
        }
    }
}

BOOST_AUTO_TEST_CASE(normalization_preserves_row_and_product_order_and_witnesses) {
    const auto raw = raw_form({{2, 3}, {1, 5}, {0, 1}, {3, 0}, {1, -5}, {2, -1}});
    const auto expected = raw_form({{0, 1}, {2, 2}});
    const row_type row {{{raw, variable_type(1)}, {variable_type(2), raw}}, raw};
    const system_type source {3, {padding_row(), row}};
    const auto normalized = source.normalized();
    BOOST_REQUIRE_EQUAL(normalized.num_variables(), 3U);
    BOOST_REQUIRE_EQUAL(normalized.num_constraints(), 2U);
    BOOST_CHECK(normalized.constraints[0] == padding_row());
    const auto &normalized_row = normalized.constraints[1];
    BOOST_REQUIRE_EQUAL(normalized_row.products.size(), 2U);
    const auto &[a0, b0] = normalized_row.products[0];
    const auto &[a1, b1] = normalized_row.products[1];
    // Compare the stored term order directly. Linear-form equality sorts its operands.
    BOOST_CHECK(a0.terms == expected.terms);
    BOOST_CHECK(b0.terms == form_type(variable_type(1)).terms);
    BOOST_CHECK(a1.terms == form_type(variable_type(2)).terms);
    BOOST_CHECK(b1.terms == expected.terms);
    BOOST_CHECK(normalized_row.c.terms == expected.terms);
    BOOST_CHECK(source.constraints[1].products[0].first.terms == raw.terms);
    BOOST_CHECK(normalized.normalized() == normalized);
    for (unsigned mask = 0; mask < 8; ++mask) {
        const auto witness = boolean_witness(3, mask);
        BOOST_CHECK_EQUAL(normalized.is_satisfied(witness), source.is_satisfied(witness));
    }
}

BOOST_AUTO_TEST_CASE(rejects_out_of_range_indices_before_cancellation_or_zero_removal) {
    const form_type zero;
    for (const auto &bad : {raw_form({{3, 0}}), raw_form({{3, 1}, {3, -1}})}) {
        const std::vector<row_type> invalid_rows = {
            {{{zero, zero}, {bad, zero}}, zero}, {{{zero, zero}, {zero, bad}}, zero}, {{{zero, zero}}, bad}};
        for (const auto &row : invalid_rows) {
            const system_type system {2, {padding_row(), row}};
            BOOST_CHECK(!system.is_valid());
            BOOST_CHECK(!system.is_satisfied({1, 0, 0}));
            BOOST_CHECK_THROW(system.normalized(), std::invalid_argument);
        }
    }
}

BOOST_AUTO_TEST_CASE(checks_length_constant_and_unused_witness_bits) {
    const system_type system {2, {padding_row()}};
    BOOST_CHECK(system.is_satisfied({1, 0, 1}));
    BOOST_CHECK(!system.is_satisfied({}));
    BOOST_CHECK(!system.is_satisfied({1, 0}));
    BOOST_CHECK(!system.is_satisfied({1, 0, 1, 0}));
    BOOST_CHECK(!system.is_satisfied({0, 0, 1}));
    BOOST_CHECK(!system.is_satisfied({2, 0, 1}));
    BOOST_CHECK(!system.is_satisfied({1, 0, 2}));
}

BOOST_AUTO_TEST_CASE(empty_system_and_invalid_dimensions) {
    const system_type empty;
    BOOST_CHECK(empty.is_valid());
    BOOST_CHECK_EQUAL(empty.max_products_per_constraint(), 0U);
    BOOST_CHECK(empty.is_satisfied({1}));
    BOOST_CHECK(!empty.is_satisfied({0}));
    BOOST_CHECK(empty.normalized() == empty);

    for (const auto &invalid :
         {system_type {0, {row_type {}}}, system_type {std::numeric_limits<std::size_t>::max(), {}}}) {
        BOOST_CHECK(!invalid.is_valid());
        BOOST_CHECK(!invalid.is_satisfied({1}));
        BOOST_CHECK(!invalid.is_satisfied({}));
        BOOST_CHECK_THROW(invalid.normalized(), std::invalid_argument);
    }
}

BOOST_AUTO_TEST_SUITE_END()
