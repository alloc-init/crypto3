//---------------------------------------------------------------------------//
// Copyright (c) 2026 Alloc Init Labs Inc.
// Copyright (c) 2026 [[alloc]init]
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

#define BOOST_TEST_MODULE r1cs_builder_test

#include <nil/crypto3/zk/snark/arithmetization/r1cs/builder.hpp>

#include <array>
#include <cstddef>
#include <limits>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

#include <boost/multiprecision/cpp_int.hpp>
#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/fields/bls12/scalar_field.hpp>

namespace {
    using field_type = nil::crypto3::algebra::fields::bls12_scalar_field<381>;
    using builder = nil::crypto3::zk::snark::r1cs_builder<field_type>;
    using system_type = nil::crypto3::zk::snark::r1cs_constraint_system<field_type>;
    using row_type = builder::constraint_type;
    using variable = builder::variable_type;
    using combination = builder::combination_type;
    using value = builder::value_type;

    using assignment = std::vector<value>;
    static_assert(!std::is_constructible_v<builder, assignment, assignment &>);
    static_assert(!std::is_constructible_v<builder, std::array<value, 2>, assignment &>);
    static_assert(std::is_constructible_v<builder, const assignment &, assignment &>);
    static_assert(std::is_constructible_v<builder, std::array<value, 2> &, assignment &>);
    static_assert(std::is_constructible_v<builder, std::span<const value>, assignment &>);

    template<typename Builder>
    constexpr bool binds_temporary_primary = requires(assignment &aux) { Builder({{0, 1}}, aux); } ||
                                             requires(assignment &aux) { Builder({assignment {0, 1}}, aux); };
    static_assert(!binds_temporary_primary<builder>);

    struct row_sink {
        const std::vector<row_type> &expected;
        std::size_t primary_input_size = 2;
        std::size_t auxiliary_input_size = 0;
        std::size_t rows = 0;

        void add_constraint(const row_type &row) {
            BOOST_REQUIRE_LT(rows, expected.size());
            BOOST_CHECK(row.a.terms == expected[rows].a.terms);
            BOOST_CHECK(row.b.terms == expected[rows].b.terms);
            BOOST_CHECK(row.c.terms == expected[rows].c.terms);
            ++rows;
        }
    };
}    // namespace

BOOST_AUTO_TEST_SUITE(r1cs_builder_test_suite)

BOOST_AUTO_TEST_CASE(one_circuit_computes_arithmetic_and_emits_ordered_terms) {
    unsigned assignments = 0, rows = 0;
    const variable x {1}, y {2}, z {3};
    const auto circuit = [&](builder &b) {
        const auto product = b.multiply(x + y, x + z);
        const auto square = b.allocate([&] {
            ++assignments;
            return b.value(product) * b.value(product);
        });
        b.enforce([&] {
            ++rows;
            return row_type {product, product, square};
        });
        b.assert_equal(x + x, x * value {2});
        return square;
    };

    system_type cs;
    cs.primary_input_size = 2;
    cs.auxiliary_input_size = 1;
    builder constraints(cs);
    const auto output = circuit(constraints);
    BOOST_CHECK_EQUAL(output.index, 5U);
    BOOST_CHECK_EQUAL(assignments, 0U);
    BOOST_CHECK_EQUAL(rows, 1U);
    BOOST_REQUIRE_EQUAL(cs.num_constraints(), 3U);
    BOOST_CHECK(cs.is_valid());
    BOOST_CHECK(cs.constraints[0].a.terms == (combination {x} + combination {y}).terms);
    BOOST_CHECK(cs.constraints[2].a.terms == (combination {x * value {2}}).terms);

    const std::vector<value> inputs {2, 3};
    std::vector<value> auxiliary {7};
    builder witness(inputs, auxiliary);
    BOOST_CHECK(circuit(witness) == output);
    BOOST_CHECK_EQUAL(assignments, 1U);
    BOOST_CHECK_EQUAL(rows, 1U);
    BOOST_CHECK(witness.value(variable {0}) == value::one());
    BOOST_CHECK(auxiliary == (std::vector<value> {7, 45, 2025}));
    BOOST_CHECK(cs.is_satisfied(inputs, auxiliary));
    auxiliary.back() += value::one();
    BOOST_CHECK(!cs.is_satisfied(inputs, auxiliary));
}

BOOST_AUTO_TEST_CASE(positive_and_complemented_bits_have_identical_streamed_and_stored_rows) {
    const auto circuit = [](auto &b) {
        const auto zero = b.fixed_bit(false);
        const auto x = b.bit(1);
        const auto y = b.bit(2);
        const auto positive = b.xor_gate(x, decltype(x)::constant(true));
        const auto inverted = b.xor_bits(x.negated(), y);
        const auto product = b.and_bits(x.negated(), y);
        const auto output = b.materialize(inverted);
        const auto choice = b.select(x, y, zero);
        return std::array {b.materialize(positive), b.materialize(product), output, b.materialize(choice)};
    };

    const variable one {0}, x {1}, y {2}, zero {3};
    const combination a {x}, b {y}, c {one};
    const std::vector<row_type> expected {{zero, one, value::zero()},
                                          {x, x, x},
                                          {y, y, y},
                                          {x * value {2}, one, a + c - combination {variable {4}}},
                                          {x * value {2}, y, a + b - combination {variable {5}}},
                                          {c - a, y, variable {6}},
                                          {c - combination {variable {5}}, one, variable {7}},
                                          {x, b - combination {zero}, combination {variable {8}} - combination {zero}}};
    row_sink sink {expected};
    nil::crypto3::zk::snark::r1cs_builder<field_type, row_sink> stream(sink);
    const auto output = circuit(stream);
    BOOST_CHECK(output == (std::array<variable, 4> {4, 6, 7, 8}));
    BOOST_CHECK_EQUAL(sink.rows, expected.size());
    BOOST_CHECK_EQUAL(sink.auxiliary_input_size, 6U);

    system_type cs;
    cs.primary_input_size = 2;
    builder constraints(cs);
    BOOST_CHECK(circuit(constraints) == output);
    BOOST_CHECK(cs.constraints == expected);
    BOOST_CHECK(cs.is_valid());
    const std::vector<value> inputs {0, 1};
    std::vector<value> auxiliary;
    builder witness(inputs, auxiliary);
    BOOST_CHECK(circuit(witness) == output);
    BOOST_CHECK(auxiliary == (std::vector<value> {0, 1, 1, 1, 0, 0}));
    BOOST_CHECK(cs.is_satisfied(inputs, auxiliary));
}

BOOST_AUTO_TEST_CASE(boolean_truth_table_and_witness_tampering) {
    const auto circuit = [](builder &b) {
        const auto a = b.bit(1);
        const auto x = b.bit(2);
        const auto y = b.bit(3);
        const auto both = b.and_bits(x.negated(), y);
        const auto same = b.xor_bits(x, y.negated());
        const auto out = b.select(a.negated(), both, same);
        const auto check = b.allocate_bit([&] { return b.value(out); });
        b.assert_equal(check.expression(), out.expression());
        return b.materialize(out);
    };
    system_type cs;
    cs.primary_input_size = 1;
    cs.auxiliary_input_size = 2;
    builder constraints(cs);
    const auto output = circuit(constraints);
    BOOST_CHECK(cs.is_valid());
    for (unsigned mask = 0; mask < 8; ++mask) {
        const bool a = mask & 1, x = mask & 2, y = mask & 4;
        const std::vector<value> inputs {a};
        std::vector<value> auxiliary {x, y};
        builder witness(inputs, auxiliary);
        BOOST_REQUIRE(circuit(witness) == output);
        BOOST_CHECK(witness.value(output) == value {a ? x == y : (!x && y)});
        BOOST_REQUIRE(cs.is_satisfied(inputs, auxiliary));
        for (std::size_t i = 2; i < auxiliary.size(); ++i) {
            auxiliary[i] = value::one() - auxiliary[i];
            BOOST_CHECK(!cs.is_satisfied(inputs, auxiliary));
            auxiliary[i] = value::one() - auxiliary[i];
        }
        BOOST_CHECK(!cs.is_satisfied({2}, auxiliary));
    }
}

BOOST_AUTO_TEST_CASE(folds_only_by_wire_identity_and_literals) {
    system_type cs;
    cs.primary_input_size = 1;
    builder b(cs);
    const auto x = b.bit(1);
    const auto one = builder::bit_type::constant(true);
    const auto zero = builder::bit_type {};
    BOOST_CHECK(b.xor_bits(x, x) == zero);
    BOOST_CHECK(b.xor_bits(x, x.negated()) == one);
    BOOST_CHECK(b.xor_bits(x, one) == x.negated());
    BOOST_CHECK(b.xor_bits(zero, x) == x);
    BOOST_CHECK(b.and_bits(one, x) == x);
    BOOST_CHECK(b.and_bits(x, zero) == zero);
    BOOST_CHECK(b.and_bits(x, x.negated()) == zero);
    BOOST_CHECK(b.and_bits(x, x) == x);
    BOOST_CHECK(b.and_bits({}, {}) == zero);
    BOOST_CHECK(b.xor_bits({}, {}) == zero);
    BOOST_CHECK(b.or_bits(x, x.negated()) == one);
    BOOST_CHECK(b.nand_bits(one, x) == x.negated());
    BOOST_CHECK(b.and_all({}) == one);
    BOOST_CHECK(b.or_all({}) == zero);
    BOOST_CHECK(b.xor_all({}) == zero);
    BOOST_CHECK(b.nand_all({}) == zero);
    BOOST_CHECK(b.select(one, x, zero) == x);
    BOOST_CHECK(b.select(zero, x, one) == one);
    BOOST_CHECK(b.select(x, one, one) == one);
    BOOST_CHECK_EQUAL(b.materialize(one).index, 0U);
    BOOST_CHECK_EQUAL(cs.num_constraints(), 1U);
    BOOST_CHECK_EQUAL(cs.auxiliary_input_size, 0U);
    const auto second = b.bit(1);
    BOOST_CHECK(second == x);
    BOOST_CHECK_EQUAL(cs.num_constraints(), 2U);
}

BOOST_AUTO_TEST_CASE(boolean_reductions_with_complemented_inputs) {
    const auto circuit = [](builder &b) {
        const std::array bits {b.bit(1), b.bit(2).negated(), b.bit(3)};
        return std::array {b.and_all(bits),
                           b.or_all(bits),
                           b.xor_all(bits),
                           b.nand_all(bits),
                           b.or_bits(bits[0], bits[1]),
                           b.nand_bits(bits[0], bits[1])};
    };
    system_type cs;
    cs.primary_input_size = 3;
    builder constraints(cs);
    circuit(constraints);
    BOOST_REQUIRE(cs.is_valid());
    BOOST_CHECK_EQUAL(cs.auxiliary_input_size, 10U);
    for (unsigned mask = 0; mask < 8; ++mask) {
        const bool a = mask & 1, b = mask & 2, c = mask & 4;
        const assignment primary {a, !b, c};
        assignment auxiliary;
        builder witness(primary, auxiliary);
        const auto result = circuit(witness);
        const std::array expected {a && b && c, a || b || c, (a != b) != c, !(a && b && c), a || b, !(a && b)};
        for (std::size_t i = 0; i < expected.size(); ++i) {
            BOOST_CHECK_EQUAL(witness.value(result[i]), expected[i]);
        }
        BOOST_CHECK(cs.is_satisfied(primary, auxiliary));
        auxiliary.back() += value::one();
        BOOST_CHECK(!cs.is_satisfied(primary, auxiliary));
    }
}

BOOST_AUTO_TEST_CASE(rejects_malformed_inputs_before_appending) {
    system_type cs;
    cs.primary_input_size = 1;
    builder b(cs);
    const variable x {1}, missing {2};
    BOOST_CHECK_THROW(b.value(x), std::logic_error);
    BOOST_CHECK_THROW(b.bit(missing), std::invalid_argument);
    BOOST_CHECK_THROW(b.enforce(x, missing, x), std::invalid_argument);
    BOOST_CHECK_THROW(b.multiply(x, missing - combination {missing}), std::invalid_argument);
    system_type other;
    other.primary_input_size = 1;
    builder elsewhere(other);
    const auto foreign = elsewhere.bit(1);
    BOOST_CHECK_THROW(b.xor_bits(foreign, foreign), std::invalid_argument);
    BOOST_CHECK_THROW(b.materialize(foreign), std::invalid_argument);
    BOOST_CHECK_EQUAL(cs.num_constraints(), 0U);
    BOOST_CHECK_EQUAL(cs.auxiliary_input_size, 0U);

    std::vector<value> auxiliary {2, 1};
    builder witness({}, auxiliary);
    BOOST_CHECK_THROW(witness.validate_bit_input(1), std::invalid_argument);
    BOOST_CHECK_THROW(witness.bit(1), std::invalid_argument);
    BOOST_CHECK_THROW(witness.value(variable {3}), std::invalid_argument);
    const auto overlap = std::span<const value>(auxiliary).subspan(1);
    BOOST_CHECK_THROW((builder {overlap, auxiliary}), std::invalid_argument);
    BOOST_CHECK(auxiliary == (std::vector<value> {2, 1}));
    const auto stale = witness.bit(2);
    auxiliary.pop_back();
    BOOST_CHECK_THROW(witness.xor_bits(stale, stale), std::invalid_argument);
    BOOST_CHECK_THROW(witness.materialize(stale), std::invalid_argument);

    cs.primary_input_size = std::numeric_limits<std::size_t>::max() - 1;
    BOOST_CHECK_THROW(b.fixed_bit(false), std::length_error);
    cs.auxiliary_input_size = 1;
    BOOST_CHECK_THROW((builder {cs}), std::length_error);
    BOOST_CHECK_EQUAL(cs.num_constraints(), 0U);
}

BOOST_AUTO_TEST_CASE(witness_bits_cannot_skip_boolean_constraints_on_a_shared_sink) {
    struct sink {
        assignment witness {1};
        std::size_t primary_input_size = 0, auxiliary_input_size = 1, rows = 0;

        void add_constraint(const row_type &) {
            ++rows;
        }
    } shared;
    using stream_builder = nil::crypto3::zk::snark::r1cs_builder<field_type, sink>;
    stream_builder constraints(shared), witness({}, shared.witness);
    const auto assigned = witness.bit(1);
    BOOST_CHECK_THROW(constraints.materialize(assigned), std::invalid_argument);
    BOOST_CHECK_EQUAL(shared.rows, 0U);
    const auto constrained = constraints.bit(1);
    BOOST_CHECK(assigned != constrained);
    BOOST_CHECK_THROW(witness.materialize(constrained), std::invalid_argument);
    BOOST_CHECK_EQUAL(shared.rows, 1U);
}

BOOST_AUTO_TEST_CASE(interleaved_builders_follow_the_current_assignment_size) {
    system_type cs;
    builder first(cs), second(cs);
    const auto x = first.fixed_bit(true);
    const auto y = second.fixed_bit(false);
    BOOST_CHECK_EQUAL(first.materialize(x).index, 1U);
    BOOST_CHECK_EQUAL(second.materialize(y).index, 2U);
    BOOST_CHECK_EQUAL(first.materialize(first.xor_bits(x, y)).index, 3U);
    BOOST_CHECK(cs.is_valid());
    BOOST_CHECK(cs.is_satisfied({}, {1, 0, 1}));
}

BOOST_AUTO_TEST_CASE(public_allocation_preserves_existing_inputs_and_observes_growth) {
    unsigned calls = 0;
    const auto circuit = [&](auto &b) {
        auto child = b.scoped("inputs");
        variable last;
        for (std::size_t i = 1; i <= 64; ++i) {
            last = child.allocate_public([&] {
                ++calls;
                return b.value(variable {i}) + value::one();
            });
        }
        return b.multiply(last, variable {1});
    };

    system_type cs;
    cs.primary_input_size = 1;
    builder constraints(cs);
    const auto out = circuit(constraints);
    BOOST_CHECK_EQUAL(calls, 0U);
    BOOST_CHECK_EQUAL(out.index, 66U);
    BOOST_CHECK_EQUAL(cs.primary_input_size, 65U);
    BOOST_CHECK_EQUAL(cs.auxiliary_input_size, 1U);
    BOOST_CHECK(cs.is_valid());
    row_sink sink {cs.constraints, 1};
    nil::crypto3::zk::snark::r1cs_builder<field_type, row_sink> streaming(sink);
    BOOST_CHECK(circuit(streaming) == out);
    BOOST_CHECK_EQUAL(sink.primary_input_size, cs.primary_input_size);
    BOOST_CHECK_EQUAL(sink.rows, cs.num_constraints());

    assignment primary {2}, auxiliary;
    auto witness = builder::with_public_inputs(primary, auxiliary);
    BOOST_CHECK(circuit(witness) == out);
    BOOST_CHECK_EQUAL(calls, 64U);
    BOOST_REQUIRE_EQUAL(primary.size(), 65U);
    BOOST_CHECK(primary.front() == value {2});
    BOOST_CHECK(primary.back() == value {66});
    BOOST_CHECK(witness.value(out) == value {132});
    BOOST_CHECK(cs.is_satisfied(primary, auxiliary));
    primary.back() += value::one();
    BOOST_CHECK(!cs.is_satisfied(primary, auxiliary));
}

BOOST_AUTO_TEST_CASE(witness_bits_bind_the_primary_storage_as_well_as_the_auxiliary_vector) {
    assignment primary {1, 2}, other {2, 1}, auxiliary;
    auto writable = builder::with_public_inputs(primary, auxiliary);
    auto same = builder::with_public_inputs(primary, auxiliary);
    auto different = builder::with_public_inputs(other, auxiliary);
    const auto bit = writable.bit(1);
    BOOST_CHECK_THROW(different.select(bit, value {9}, value {4}), std::invalid_argument);
    BOOST_CHECK(auxiliary.empty());
    auto scope = writable.scoped("more");
    for (unsigned i = 0; i < 128; ++i) {
        scope.allocate_public([] { return value::one(); });
    }
    BOOST_CHECK(same.value(bit));
    BOOST_CHECK(same.bit(1) == bit);
    BOOST_CHECK(writable.value(scope.bit(3)));

    builder fixed(primary, auxiliary);
    builder fixed_same(std::span<const value>(primary), auxiliary);
    builder fixed_short(std::span<const value>(primary).first(1), auxiliary);
    builder fixed_other(other, auxiliary);
    const auto input = fixed.bit(1);
    BOOST_CHECK(fixed_same.value(input));
    BOOST_CHECK_THROW(fixed_short.value(input), std::invalid_argument);
    BOOST_CHECK_THROW(fixed_other.value(input), std::invalid_argument);
    BOOST_CHECK_THROW(fixed.value(bit), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(public_allocation_rejects_invalid_storage_order_and_exhaustion) {
    assignment primary, auxiliary;
    BOOST_CHECK_THROW(builder::with_public_inputs(primary, primary), std::invalid_argument);
    unsigned calls = 0;
    const auto assignment_fn = [&] {
        ++calls;
        return value::one();
    };
    builder fixed(primary, auxiliary);
    BOOST_CHECK_THROW(fixed.allocate_public(assignment_fn), std::logic_error);
    auto witness = builder::with_public_inputs(primary, auxiliary);
    witness.fixed_bit(true);
    BOOST_CHECK_THROW(witness.allocate_public(assignment_fn), std::logic_error);
    BOOST_CHECK(primary.empty());
    BOOST_CHECK_EQUAL(auxiliary.size(), 1U);

    system_type cs;
    cs.auxiliary_input_size = 1;
    builder constraints(cs);
    BOOST_CHECK_THROW(constraints.allocate_public(assignment_fn), std::logic_error);
    BOOST_CHECK_EQUAL(cs.primary_input_size, 0U);
    cs.auxiliary_input_size = 0;
    cs.primary_input_size = std::numeric_limits<std::size_t>::max() - 2;
    BOOST_CHECK_THROW(constraints.is_zero(variable {0}), std::length_error);
    BOOST_CHECK_THROW(constraints.divide(variable {0}, variable {0}), std::length_error);
    BOOST_CHECK_EQUAL(cs.auxiliary_input_size, 0U);
    BOOST_CHECK_EQUAL(constraints.allocate_public(assignment_fn).index, std::numeric_limits<std::size_t>::max() - 1);
    BOOST_CHECK_THROW(constraints.allocate_public(assignment_fn), std::length_error);
    BOOST_CHECK_EQUAL(calls, 0U);
}

BOOST_AUTO_TEST_CASE(zero_predicate_and_field_selection_bind_every_intermediate) {
    const variable x {1}, y {2};
    const auto circuit = [&](builder &b) {
        const auto zero = b.is_zero(x - combination {y});
        const auto selected = b.select(zero.negated(), x + y, y * value {7});
        return std::array {b.materialize(zero), selected};
    };

    system_type cs;
    cs.primary_input_size = 2;
    builder constraints(cs);
    const auto out = circuit(constraints);
    BOOST_REQUIRE(cs.is_valid());
    BOOST_CHECK_EQUAL(cs.num_constraints(), 4U);
    for (unsigned i : {0U, 1U, 2U}) {
        const assignment primary {i, 1};
        assignment auxiliary;
        builder witness(primary, auxiliary);
        BOOST_CHECK(circuit(witness) == out);
        BOOST_CHECK(witness.value(out[0]) == value {i == 1});
        BOOST_CHECK(witness.value(out[1]) == value {i == 1 ? 7U : i + 1});
        BOOST_REQUIRE(cs.is_satisfied(primary, auxiliary));
        for (auto &wire : auxiliary) {
            wire += value::one();
            BOOST_CHECK(!cs.is_satisfied(primary, auxiliary));
            wire -= value::one();
        }
    }
    // x * t = 1 - z alone would admit this incorrect zero predicate for a nonzero x.
    BOOST_CHECK(!cs.is_satisfied({2, 1}, {0, 1, 7}));
    BOOST_CHECK(!cs.is_satisfied({1, 1}, {7, 1, 7}));
}

BOOST_AUTO_TEST_CASE(checked_division_and_nonzero_assertions_reject_zero_denominators) {
    const variable x {1}, y {2};
    system_type cs;
    cs.primary_input_size = 2;
    builder constraints(cs);
    const auto out = constraints.divide(x, y);
    BOOST_CHECK(cs.is_valid());
    BOOST_CHECK_EQUAL(out.index, 4U);
    BOOST_CHECK(!cs.is_satisfied({0, 0}, {0, 0}));
    BOOST_CHECK(!cs.is_satisfied({0, 0}, {5, 7}));
    BOOST_CHECK(!cs.is_satisfied({3, 0}, {1, 3}));
    const assignment zero {0, 0};
    assignment auxiliary;
    builder invalid(zero, auxiliary);
    BOOST_CHECK_THROW(invalid.divide(x, y), std::domain_error);
    BOOST_CHECK_THROW(invalid.inverse(y), std::domain_error);
    BOOST_CHECK_THROW(invalid.assert_nonzero(y), std::domain_error);
    BOOST_CHECK(auxiliary.empty());

    const assignment primary {12, 3};
    builder witness(primary, auxiliary);
    BOOST_CHECK(witness.divide(x, y) == out);
    BOOST_CHECK(witness.value(out) == value {4});
    BOOST_CHECK(cs.is_satisfied(primary, auxiliary));
    BOOST_CHECK(!cs.is_satisfied(primary, {0, 4}));
    BOOST_CHECK(!cs.is_satisfied(primary, {auxiliary[0], 5}));
    const auto check = [&](builder &b) {
        b.assert_nonzero(x - combination {y});
        b.assert_zero(combination {out} - value {4});
        return b.inverse(y);
    };
    const auto inverse = check(constraints);
    BOOST_CHECK(check(witness) == inverse);
    BOOST_CHECK(witness.value(inverse) * value {3} == value::one());
    BOOST_CHECK(cs.is_satisfied(primary, auxiliary));
    auxiliary[2] = value::zero();
    BOOST_CHECK(!cs.is_satisfied(primary, auxiliary));
}

BOOST_AUTO_TEST_CASE(field_operations_reject_unallocated_inputs_before_emission) {
    const variable x {1}, missing {2};
    system_type cs;
    cs.primary_input_size = 1;
    builder b(cs);
    const auto one = builder::bit_type::constant(true);
    BOOST_CHECK_THROW(b.select(one, x, missing), std::invalid_argument);
    BOOST_CHECK_THROW(b.assert_zero(missing), std::invalid_argument);
    BOOST_CHECK_THROW(b.assert_nonzero(missing), std::invalid_argument);
    BOOST_CHECK_THROW(b.is_zero(missing), std::invalid_argument);
    BOOST_CHECK_THROW(b.divide(missing, x), std::invalid_argument);
    BOOST_CHECK_THROW(b.divide(x, missing), std::invalid_argument);
    BOOST_CHECK_THROW(b.evaluate(x), std::logic_error);
    BOOST_CHECK_EQUAL(cs.auxiliary_input_size, 0U);
    BOOST_CHECK_EQUAL(cs.num_constraints(), 0U);
}

BOOST_AUTO_TEST_CASE(guarded_assertions_constrain_disabled_hints_and_active_relations) {
    const variable x {2}, y {3};
    const auto circuit = [&](builder &b) {
        const auto guard = b.bit(1);
        b.assert_equal_if(guard.negated(), x + x, y);
        b.assert_not_equal_if(guard, x + x, y);
        return std::array {b.is_equal(x + x, y), b.is_not_equal(x + x, y)};
    };
    system_type cs;
    cs.primary_input_size = 3;
    builder constraints(cs);
    constraints.assert_not_equal_if({}, x, x);
    constraints.assert_equal_if({}, x, y);
    BOOST_CHECK_EQUAL(cs.num_constraints(), 0U);
    circuit(constraints);
    BOOST_REQUIRE(cs.is_valid());
    for (bool enabled : {false, true}) {
        for (bool different : {false, true}) {
            const assignment primary {enabled, 3, different ? 5 : 6};
            assignment auxiliary;
            builder witness(primary, auxiliary);
            if (enabled && !different) {
                BOOST_CHECK_THROW(circuit(witness), std::domain_error);
                BOOST_CHECK(auxiliary.empty());
                BOOST_CHECK(!cs.is_satisfied(primary, {0, 0, 1, 0, 1}));
                continue;
            }
            const auto bits = circuit(witness);
            BOOST_CHECK_EQUAL(witness.value(bits[0]), !different);
            BOOST_CHECK_EQUAL(witness.value(bits[1]), different);
            BOOST_CHECK_EQUAL(cs.is_satisfied(primary, auxiliary), enabled == different);
            if (enabled == different) {
                for (auto &wire : auxiliary) {
                    wire += value::one();
                    BOOST_CHECK(!cs.is_satisfied(primary, auxiliary));
                    wire -= value::one();
                }
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(square_and_multiply_uses_checked_little_endian_bits_or_integer_constants) {
    const variable x {1};
    const auto circuit = [&](auto &b) {
        const boost::multiprecision::cpp_int n = 8;
        const auto power = b.pow(x, n + 5, "constant");
        const typename std::remove_reference_t<decltype(b)>::bit_type exponent[] = {b.bit(2), b.bit(3).negated(),
                                                                                    b.bit(4)};
        return std::array {power, b.pow(x, exponent, "variable")};
    };
    system_type cs;
    cs.primary_input_size = 4;
    builder constraints(cs);
    builder::bit_type constant[] = {{}, {}};
    BOOST_CHECK(constraints.pow(x, 1) == combination {x});
    BOOST_CHECK(constraints.pow(x, 0) == combination {value::one()});
    BOOST_CHECK(constraints.pow(x, {}) == combination {value::one()});
    BOOST_CHECK(constraints.pow(x, constant) == combination {value::one()});
    BOOST_CHECK_EQUAL(cs.num_constraints(), 0U);
    const auto output = circuit(constraints);
    BOOST_CHECK_EQUAL(cs.num_constraints(), 5U + 3U + 7U);
    BOOST_REQUIRE(cs.is_valid());
    row_sink sink {cs.constraints, 4};
    nil::crypto3::zk::snark::r1cs_builder<field_type, row_sink> stream(sink);
    BOOST_CHECK(circuit(stream) == output);
    BOOST_CHECK_EQUAL(sink.rows, cs.num_constraints());
    for (unsigned base : {0U, 1U, 3U}) {
        for (unsigned exponent = 0; exponent < 8; ++exponent) {
            const assignment primary {base, exponent & 1, !(exponent & 2), exponent >> 2};
            assignment auxiliary;
            builder witness(primary, auxiliary);
            BOOST_REQUIRE(circuit(witness) == output);
            BOOST_CHECK(witness.evaluate(output[0]) == value {base}.pow(13));
            BOOST_CHECK(witness.evaluate(output[1]) == value {base}.pow(exponent));
            BOOST_REQUIRE(cs.is_satisfied(primary, auxiliary));
            auxiliary.back() += value::one();
            BOOST_CHECK(!cs.is_satisfied(primary, auxiliary));
        }
    }
}

BOOST_AUTO_TEST_CASE(constant_exponents_are_read_before_the_first_product) {
    const variable x {1};
    system_type cs;
    cs.auxiliary_input_size = 5;
    builder constraints(cs);
    const auto result = constraints.pow(x, cs.auxiliary_input_size);
    BOOST_CHECK_EQUAL(cs.num_constraints(), 3U);
    assignment auxiliary {2, 0, 0, 0, 0};
    builder witness({}, auxiliary);
    BOOST_REQUIRE(witness.pow(x, auxiliary.size()) == result);
    BOOST_CHECK(witness.evaluate(result) == value {32});
    BOOST_CHECK(cs.is_satisfied({}, auxiliary));
}

BOOST_AUTO_TEST_CASE(inner_product_folds_scalars_and_accumulates_repeated_terms) {
    const variable x {1}, y {2};
    const combination left[] = {x + y, value {2}, y + y, {}};
    const combination right[] = {x + x, x + y, value {3}, x};
    system_type cs;
    cs.primary_input_size = 2;
    builder constraints(cs);
    const auto output = constraints.inner_product(left, right);
    BOOST_CHECK_EQUAL(cs.num_constraints(), 1U);
    BOOST_CHECK(output.is_valid(cs.num_variables() + 1));
    BOOST_CHECK(cs.is_valid());
    const assignment primary {2, 3};
    assignment auxiliary;
    builder witness(primary, auxiliary);
    BOOST_CHECK(witness.inner_product(left, right).terms == output.terms);
    BOOST_CHECK(witness.evaluate(output) == value {48});
    BOOST_CHECK(witness.evaluate(witness.inner_product({}, {})).is_zero());
    BOOST_CHECK(cs.is_satisfied(primary, auxiliary));
    auxiliary.front() += value::one();
    BOOST_CHECK(!cs.is_satisfied(primary, auxiliary));
}

BOOST_AUTO_TEST_CASE(new_operations_preflight_every_input_before_allocation_or_folding) {
    system_type cs, other;
    cs.primary_input_size = other.primary_input_size = 2;
    builder b(cs), foreign(other);
    const auto outsider = foreign.bit(1);
    const std::array bits {b.bit(1), b.bit(2), outsider};
    const variable x {1}, missing {3};
    const combination left[] = {x, value::zero()};
    const combination right[] = {x, missing};
    BOOST_CHECK_THROW(b.and_all(bits), std::invalid_argument);
    BOOST_CHECK_THROW(b.or_all(bits), std::invalid_argument);
    BOOST_CHECK_THROW(b.nand_all(bits), std::invalid_argument);
    BOOST_CHECK_THROW(b.xor_all(bits), std::invalid_argument);
    BOOST_CHECK_THROW(b.assert_equal_if(outsider, x, x), std::invalid_argument);
    BOOST_CHECK_THROW(b.assert_not_equal_if(outsider, x, x), std::invalid_argument);
    BOOST_CHECK_THROW(b.assert_equal_if({}, x, missing), std::invalid_argument);
    BOOST_CHECK_THROW(b.assert_not_equal_if({}, x, missing), std::invalid_argument);
    BOOST_CHECK_THROW(b.is_equal(missing, missing), std::invalid_argument);
    BOOST_CHECK_THROW(b.is_not_equal(x, missing), std::invalid_argument);
    BOOST_CHECK_THROW(b.pow(x, bits), std::invalid_argument);
    BOOST_CHECK_THROW(b.pow(x, -1), std::invalid_argument);
    BOOST_CHECK_THROW(b.pow(missing, 0), std::invalid_argument);
    BOOST_CHECK_THROW(b.inner_product(left, {}), std::invalid_argument);
    BOOST_CHECK_THROW(b.inner_product(left, right), std::invalid_argument);
    BOOST_CHECK_EQUAL(cs.auxiliary_input_size, 0U);
    BOOST_CHECK_EQUAL(cs.num_constraints(), 2U);
}

BOOST_AUTO_TEST_CASE(diagnostic_names_survive_nested_scopes_and_do_not_change_rows) {
    const auto circuit = [](auto &b) {
        auto child = b.scoped(std::string("transaction")).scoped("fees");
        const auto a = child.bit(1, "input");
        const auto y = child.select(a, variable {2}, value::zero(), "selected");
        BOOST_CHECK_THROW(child.scoped("bad").assert_zero(variable {4}), std::invalid_argument);
        child.assert_zero(y, "balance");
        b.scoped("audit").is_zero(y);
        b.enforce([&] { return row_type {y, y, y}; }, "final");
    };
    system_type cs;
    cs.primary_input_size = 2;
    builder plain(cs);
    circuit(plain);
    BOOST_REQUIRE(cs.is_valid());
    row_sink sink {cs.constraints};
    std::vector<std::string> names;
    auto observer = [&, count = 0U](std::string_view path, const row_type &row) mutable {
        BOOST_REQUIRE_EQUAL(count, sink.rows);
        BOOST_CHECK(row == cs.constraints.at(count++));
        names.emplace_back(path);
    };
    nil::crypto3::zk::snark::r1cs_builder<field_type, row_sink> stream(sink, observer);
    circuit(stream);
    BOOST_CHECK_EQUAL(sink.rows, cs.num_constraints());
    BOOST_CHECK(names == (std::vector<std::string> {"transaction/fees/input", "transaction/fees/selected",
                                                    "transaction/fees/balance", "audit", "audit", "audit", "final"}));
}

BOOST_AUTO_TEST_SUITE_END()
