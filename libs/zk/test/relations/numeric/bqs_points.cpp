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

#define BOOST_TEST_MODULE bqs_points_test
#include <boost/test/unit_test.hpp>

#include <array>
#include <cstddef>
#include <stdexcept>
#include <utility>
#include <vector>

#include <nil/crypto3/algebra/fields/field_order.hpp>
#include <nil/crypto3/zk/snark/reductions/groth16_to_bqs/miller_lines.hpp>

namespace {
    using namespace nil::crypto3;
    using points = zk::snark::reductions::groth16_bqs_points;
    using fp = points::fp;
    using fp2 = points::fp2;
    using policy = points::policy_type;
    using g1 = points::statement::g1_type::value_type;
    using g2 = points::statement::g2_type::value_type;
    using base = g1::field_type::value_type;
    using extension = g2::field_type::value_type;

    // Recompute the G2 powers and differences after editing a coordinate directly in the witness.
    void recompute_g2_arithmetic(fp::witness_type &w, const points::g2_point &point) {
        for (const auto &power : point.powers) {
            fp2::assign(w, power);
        }
        for (const auto &coefficient : point.differences) {
            fp::assign(w, coefficient);
        }
    }
}    // namespace

BOOST_AUTO_TEST_CASE(native_affine_coordinates_fill_the_same_public_layout) {
    fp::system_type system;
    const auto layout = points::constrain(system, policy::finite_only);
    const auto p = g1::one();
    const auto q = g2::one();
    const points::proof_type triples[] = {{p, q, -p}, {p + p, q + q, (p + p) + p}};
    auto w = fp::make_witness(system);
    for (const auto &triple : triples) {
        layout.assign(w, triple);
        BOOST_REQUIRE(system.is_satisfied(w));
        const auto a = triple.g_A.to_affine();
        const auto b = triple.g_B.to_affine();
        const auto c = triple.g_C.to_affine();
        BOOST_REQUIRE(b.X.data[0] != b.X.data[1] && b.Y.data[0] != b.Y.data[1]);
        const std::array<base, 8> expected {a.X, a.Y, b.X.data[1], b.X.data[0], b.Y.data[1], b.Y.data[0], c.X, c.Y};
        for (std::size_t word = 0; word < expected.size(); ++word) {
            const auto integer = expected[word].to_integral();
            for (std::size_t bit = 0; bit < 254; ++bit) {
                const auto slot = 1 + word * 254 + bit;
                BOOST_REQUIRE_MESSAGE(w[slot].is_one() == boost::multiprecision::bit_test(integer, bit),
                                      "wrong coordinate bit at witness slot " << slot);
            }
        }
    }

    // Each 254-bit coordinate word can hold p, although its largest canonical value is p - 1.
    const auto modulus = algebra::fields::field_characteristic<base::field_type>();
    const auto valid = w;
    for (std::size_t word = 0; word < 8; ++word) {
        w = valid;
        fp::bit_range {1 + word * 254, 254}.write(w, modulus);
        BOOST_CHECK_MESSAGE(!system.is_satisfied(w), "accepted modulus in coordinate word " << word);
    }
}

BOOST_AUTO_TEST_CASE(identity_is_bound_in_both_directions_and_finite_only_is_a_public_constraint) {
    fp::system_type generic, finite;
    const auto permissive_layout = points::constrain(generic, policy::allow_identity);
    const auto finite_layout = points::constrain(finite, policy::finite_only);
    BOOST_TEST_MESSAGE("Proof point BQS: " << generic.num_variables() << " unknowns, " << generic.num_constraints()
                                           << " rows allowing identity, " << finite.num_constraints()
                                           << " rows requiring finite points, " << finite.max_products_per_constraint()
                                           << " maximum products per row");
    const std::array selectors {permissive_layout.a.identity, permissive_layout.b.identity,
                                permissive_layout.c.identity};
    const std::array<fp::bit_range, 3> coordinates {{{1, 508}, {509, 1016}, {1525, 508}}};
    const points::proof_type generators;
    const auto blank = fp::make_witness(finite);
    auto w = blank;
    finite_layout.assign(w, generators);
    BOOST_REQUIRE(generic.is_satisfied(w) && finite.is_satisfied(w));
    const auto finite_witness = w;
    for (std::size_t i = 0; i < selectors.size(); ++i) {
        w = finite_witness;
        w[selectors[i]] = fp::scalar_type::one();
        BOOST_CHECK(!generic.is_satisfied(w));

        // Crypto3 identifies Jacobian infinity by Z = 0, regardless of its stored X and Y.
        auto triple = generators;
        if (i == 0) {
            triple.g_A.Z = base::zero();
        } else if (i == 1) {
            triple.g_B.Z = extension::zero();
        } else {
            triple.g_C.Z = base::zero();
        }
        permissive_layout.assign(w, triple);
        BOOST_REQUIRE(generic.is_satisfied(w));
        BOOST_CHECK(w[selectors[i]].is_one());
        BOOST_CHECK_EQUAL(coordinates[i].read(w), 0);
        BOOST_CHECK(!finite.is_satisfied(w));    // Supply the complete identity witness directly to the evaluator.

        if (triple.g_B.is_zero()) {
            // Leave the identity selector set and change only the last G2 coordinate word, By.real.
            auto forged = w;
            fp::assign(forged, permissive_layout.b.y.real, 1);
            recompute_g2_arithmetic(forged, permissive_layout.b);
            BOOST_CHECK_MESSAGE(!generic.is_satisfied(forged), "accepted a G2 identity with nonzero By.real");
        }

        w[selectors[i]] = fp::scalar_type::zero();
        BOOST_CHECK(!generic.is_satisfied(w));
        BOOST_CHECK(!finite.is_satisfied(w));

        // A write to any preceding finite point is visible in a blank witness.
        w = blank;
        BOOST_CHECK_THROW(finite_layout.assign(w, triple), std::invalid_argument);
        BOOST_CHECK_MESSAGE(w == blank, "modified the witness before rejecting identity at point " << i);
    }
}

BOOST_AUTO_TEST_CASE(curve_equations_reject_off_curve_coordinates_with_consistent_arithmetic) {
    fp::system_type system;
    const auto layout = points::constrain(system, policy::allow_identity);
    const points::proof_type generators;
    auto w = fp::make_witness(system);
    layout.assign(w, generators);
    BOOST_REQUIRE(system.is_satisfied(w));
    const auto valid = w;

    // y² - x³ = r + 3 looks like 3 in Fr. Recompute all intermediates so only the base-field curve check can reject it.
    const base alias = base(fp::scalar_field_type::modulus) + base(3);
    BOOST_REQUIRE(alias.is_square());
    const auto y = alias.sqrt();
    for (const auto *point : {&layout.a, &layout.c}) {
        w = valid;
        fp::assign(w, point->x, 0);
        fp::assign(w, point->y, fp2::as_integer(y));
        for (const auto &power : point->powers) {
            fp::assign(w, power);
        }
        fp::assign(w, point->differences[0]);
        BOOST_CHECK(!system.is_satisfied(w));
    }

    // Each G2 candidate violates exactly one coefficient of the twist equation.
    const auto b = generators.g_B.to_affine();
    const auto &twist_b = points::statement::g2_type::params_type::b;
    const std::pair<extension, extension> candidates[] = {
        {extension::zero(), {base::one(), twist_b.data[1] * base(2).inversed()}},
        {b.X.Frobenius_map(1), b.Y.Frobenius_map(1)}};
    for (std::size_t i = 0; i < 2; ++i) {
        const auto &[x, y] = candidates[i];
        const auto difference = y.squared() - x.squared() * x;
        BOOST_REQUIRE(difference.data[i] != twist_b.data[i] && difference.data[1 - i] == twist_b.data[1 - i]);
        w = valid;
        fp2::assign(w, layout.b.x, x);
        fp2::assign(w, layout.b.y, y);
        recompute_g2_arithmetic(w, layout.b);
        BOOST_CHECK(!system.is_satisfied(w));
    }
}

BOOST_AUTO_TEST_CASE(invalid_inputs_and_misplaced_prefix_fail_before_writing) {
    fp::system_type system;
    const auto layout = points::constrain(system, policy::allow_identity);
    auto w = fp::make_witness(system);
    const auto before = w;
    points::proof_type bad;
    bad.g_C = g1(base::zero(), base::zero(), base::one());
    BOOST_REQUIRE(!bad.is_well_formed());
    BOOST_CHECK_THROW(layout.assign(w, bad), std::invalid_argument);
    BOOST_CHECK(w == before);
    w.pop_back();
    const auto truncated = w;
    BOOST_CHECK_THROW(layout.assign(w, {}), std::out_of_range);
    BOOST_CHECK(w == truncated);

    fp::system_type occupied;
    fp::reserve_word(occupied);
    const auto original = occupied;
    BOOST_CHECK_THROW(points::constrain(occupied, policy::allow_identity), std::invalid_argument);
    BOOST_CHECK(occupied == original);
}

BOOST_AUTO_TEST_CASE(window_chords_and_subgroup_endpoint_on_the_full_twist) {
    using trace = zk::snark::reductions::groth16_bqs_miller_lines;
    using integer = fp::integer_type;
    const integer p = algebra::fields::field_characteristic<base::field_type>();
    const integer r = algebra::fields::field_characteristic<fp::scalar_field_type>();
    const integer t = p + 1 - r, order = r * (2 * p - r);    // BN254 sextic twist cofactor h = 2p - r.
    BOOST_REQUIRE(boost::multiprecision::gcd(r, 2 * p - r) == 1);
    using endomorphism = std::array<integer, 2>;    // a + b*psi, with psi² = t*psi - p.
    const auto norm = [&](const endomorphism &e) -> integer {
        const auto &[a, b] = e;
        return a * a + t * a * b + p * b * b;
    };
    std::vector<endomorphism> nodes {{1, 0}, {0, 1}, {-p, t}, {-p * t, t * t - p}};
    const auto &schedule = trace::schedule();
    BOOST_REQUIRE_EQUAL(schedule.size(), 81U);
    std::size_t doublings = 0, additions = 0;
    for (std::size_t i = 0; i < schedule.size(); ++i) {
        const auto op = schedule[i];
        const auto lhs = nodes.at(op.left), rhs = nodes.at(op.right);
        const endomorphism sum {lhs[0] + op.sign * rhs[0], lhs[1] + op.sign * rhs[1]};
        // A common kernel point would have order dividing both the endomorphism norm and the full
        // twist order. Checking both signs excludes equal x, including inverse points, on every chord.
        BOOST_REQUIRE(boost::multiprecision::gcd(norm(sum), order) == 1);
        if (!op.tangent()) {
            const endomorphism diff {lhs[0] - op.sign * rhs[0], lhs[1] - op.sign * rhs[1]};
            BOOST_REQUIRE(boost::multiprecision::gcd(norm(diff), order) == 1);
        }
        nodes.push_back(sum);
        if (i == 0 || (i >= 4 && i + 2 < schedule.size())) {
            doublings += op.tangent();
            additions += !op.tangent();
        }
    }
    const std::array<integer, 4> table {2, 3, 5, 7};
    for (std::size_t i = 0; i < table.size(); ++i) {
        const endomorphism expected {table[i], 0};
        BOOST_CHECK(nodes[trace::first_result + i] == expected);
    }
    BOOST_CHECK_EQUAL(doublings, 65U);
    BOOST_CHECK_EQUAL(additions, 11U);
    const integer m(trace::params::ate_loop_count.backend().to_cpp_int());
    const endomorphism before_tails {m, 0};
    BOOST_CHECK(nodes[nodes.size() - 3] == before_tails);
    const auto &end = nodes.back();
    const endomorphism residual {end[0] + nodes[3][0], end[1] + nodes[3][1]};
    // On G2, psi acts as [p]. Conversely, F=m+psi-psi²+psi³ kills only r-torsion since its
    // norm kills its kernel and gcd(norm(F), r*h)=r. Together these prove the endpoint criterion.
    BOOST_CHECK((residual[0] + residual[1] * p) % r == 0);
    BOOST_CHECK(boost::multiprecision::gcd(norm(residual), order) == r);
}
