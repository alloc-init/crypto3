//---------------------------------------------------------------------------//
// Copyright (c) 2026 Alloc Init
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

#define BOOST_TEST_MODULE bqs_fp_test
#include <boost/test/unit_test.hpp>

#include <array>
#include <cstddef>
#include <limits>
#include <utility>
#include <vector>

#include <nil/crypto3/algebra/fields/field_order.hpp>
#include <nil/crypto3/zk/snark/arithmetization/bit_comparison.hpp>
#include <nil/crypto3/zk/snark/reductions/groth16_to_bqs/fp.hpp>

namespace {
    using namespace nil::crypto3;
    using fp = zk::snark::reductions::groth16_bqs_fp<>;
    using base_field = algebra::fields::alt_bn128_base_field<254>;
    using integer = fp::integer_type;

    struct field_of_five : algebra::fields::field<3> {
        static constexpr integral_type modulus = 5;
    };
    using small_fp = zk::snark::reductions::groth16_bqs_fp<field_of_five, 2>;

    bool below_base_modulus(const integer &value) {
        bool equal_prefix = true, accepted = true;
        const auto bit = [&](std::size_t j) { return boost::multiprecision::bit_test(value, j); };
        zk::snark::for_each_bit_comparison(
            base_field::modulus, fp::word_bits, fp::scalar_field_type::modulus,
            [&](std::size_t j) { equal_prefix = bit(j); }, [&](std::size_t j) { equal_prefix &= bit(j); },
            [&](std::size_t begin, std::size_t end) {
                for (auto j = begin; j < end; ++j) {
                    accepted &= !(equal_prefix && bit(j));
                }
            });
        return accepted;
    }

    template<typename Emit, typename Expected>
    void exhaust_small_operation(Emit emit, Expected expected) {
        fp::system_type system;
        const auto a = small_fp::constrain(system, small_fp::reserve_word(system));
        const auto b = small_fp::constrain(system, small_fp::reserve_word(system));
        const auto op = emit(system, a, b);
        auto w = small_fp::make_witness(system);
        for (unsigned x = 0; x < 5; ++x) {
            for (unsigned y = 0; y < 5; ++y) {
                small_fp::assign(w, a, x);
                small_fp::assign(w, b, y);
                small_fp::assign(w, op);
                const unsigned result = expected(x, y);
                BOOST_REQUIRE(system.is_satisfied(w));
                BOOST_REQUIRE(op.result.bits.read(w) == result);

                // Supply every candidate result with its valid range witness, then try *all* arithmetic auxiliaries.
                unsigned solutions = 0;
                for (unsigned z = 0; z < 5; ++z) {
                    small_fp::assign(w, op.result, z);
                    for (unsigned q = 0; q < 2; ++q) {
                        op.carries.quotient.write(w, q);
                        for (unsigned carry = 0; carry < 4; ++carry) {
                            op.carries.interior.write(w, carry);
                            if (system.is_satisfied(w)) {
                                ++solutions;
                                BOOST_CHECK_EQUAL(z, result);
                            }
                        }
                    }
                }
                BOOST_CHECK_EQUAL(solutions, 1U);
            }
        }
    }

    struct native_circuit {
        fp::system_type system;
        const fp::bit_range first = fp::reserve_word(system);
        const fp::bit_range second = fp::reserve_word(system);
        const fp::canonical_word a = fp::constrain(system, first);
        const fp::canonical_word b = fp::constrain(system, second);
        const fp::linear_operation sum = fp::add(system, a, b);
        const fp::linear_operation difference = fp::subtract(system, a, b);
        const fp::linear_operation negative = fp::negate(system, a);
        const fp::linear_operation recovered = fp::subtract(system, sum.result, b);

        fp::witness_type witness(const integer &x, const integer &y) const {
            auto w = fp::make_witness(system);
            fp::assign(w, a, x);
            fp::assign(w, b, y);
            fp::assign(w, sum);
            fp::assign(w, difference);
            fp::assign(w, negative);
            fp::assign(w, recovered);
            return w;
        }
    };

    // Convert a canonical test input to native Fp using the field's 254-bit backend.
    base_field::value_type native_element(const integer &value) {
        using fixed_backend = base_field::integral_type::backend_type::cpp_int_type;
        base_field::integral_type result;
        result.backend().from_cpp_int(fixed_backend(value.backend()));
        return result;
    }

    integer native_integer(const base_field::value_type &value) {
        return integer(value.to_integral().backend().to_cpp_int());
    }
}    // namespace

BOOST_AUTO_TEST_CASE(exhaustive_small_range_witnesses) {
    fp::system_type system;
    const auto word = small_fp::constrain(system, small_fp::reserve_word(system));
    // Three value bits, three slack bits and one carry at the radix-four boundary.
    BOOST_REQUIRE_EQUAL(system.unknowns, 7U);
    BOOST_REQUIRE_EQUAL(system.num_constraints(), 2U);
    auto w = small_fp::make_witness(system);
    std::array<unsigned, 8> solutions {};
    for (unsigned mask = 0; mask < 128; ++mask) {
        for (std::size_t j = 0; j < system.unknowns; ++j) {
            w[j + 1] = fp::scalar_type((mask >> j) & 1U);
        }
        if (system.is_satisfied(w)) {
            const unsigned x = mask & 7U, slack = (mask >> 3) & 7U;
            ++solutions[x];
            BOOST_CHECK_EQUAL(x + slack, 4U);
            BOOST_CHECK_EQUAL(mask >> 6, ((x & 3U) + (slack & 3U)) / 4);
        }
    }
    for (unsigned x = 0; x < 8; ++x) {
        BOOST_CHECK_EQUAL(solutions[x], unsigned(x < 5));
        if (x < 5) {
            small_fp::assign(w, word, x);
            BOOST_CHECK(system.is_satisfied(w));
        }
    }
}

BOOST_AUTO_TEST_CASE(exhaustive_small_modular_operations) {
    exhaust_small_operation(small_fp::add, [](unsigned x, unsigned y) { return (x + y) % 5; });
    exhaust_small_operation(small_fp::subtract, [](unsigned x, unsigned y) { return (x + 5 - y) % 5; });
    exhaust_small_operation([](auto &s, const auto &a, const auto &) { return small_fp::negate(s, a); },
                            [](unsigned x, unsigned) { return (5 - x) % 5; });
}

BOOST_AUTO_TEST_CASE(canonical_base_integers_and_scalar_aliases) {
    const integer p = algebra::fields::field_characteristic<base_field>();
    const integer r = algebra::fields::field_characteristic<fp::scalar_field_type>();
    fp::system_type system;
    const auto word = fp::constrain(system, fp::reserve_word(system));
    BOOST_REQUIRE_EQUAL(system.unknowns, 254U + 254U + 3U);
    BOOST_REQUIRE_EQUAL(system.num_constraints(), 4U);
    auto w = fp::make_witness(system);
    const std::vector<integer> cases {0, 1, r - 1, r, r + 1, p - 1, p, p + 1, (integer(1) << 254) - 1};
    for (const auto &x : cases) {
        BOOST_REQUIRE_EQUAL(below_base_modulus(x), x < p);
        if (x < p) {
            fp::assign(w, word, x);
            BOOST_REQUIRE(system.is_satisfied(w));
            BOOST_CHECK(word.bits.read(w) == x);
            BOOST_CHECK(word.slack.read(w) == p - 1 - x);
            for (std::size_t j = 0; j < fp::word_bits; ++j) {
                BOOST_CHECK_EQUAL(w[word.bits.first + j].is_one(), boost::multiprecision::bit_test(x, j));
            }
        } else {
            BOOST_CHECK_THROW(fp::assign(w, word, x), std::invalid_argument);
        }
    }
    BOOST_CHECK_THROW(fp::assign(w, word, -1), std::invalid_argument);

    // p + (r - 1) aliases p - 1 in Fr. No choice of the three carries can satisfy these integer columns.
    word.bits.write(w, p);
    word.slack.write(w, r - 1);
    for (unsigned carries = 0; carries < 8; ++carries) {
        word.carries.interior.write(w, carries);
        BOOST_CHECK(!system.is_satisfied(w));
    }
}

BOOST_AUTO_TEST_CASE(native_operations_cross_each_limb_boundary) {
    const native_circuit circuit;
    const integer p = algebra::fields::field_characteristic<base_field>();
    const integer r = algebra::fields::field_characteristic<fp::scalar_field_type>();
    std::vector<std::pair<integer, integer>> pairs {{0, 0},     {0, 1}, {1, 0}, {p - 1, 1}, {p - 1, p - 1},
                                                    {r - 1, 1}, {r, 0}, {0, r}, {r, p - 1}};
    for (unsigned bit : {64, 128, 192}) {
        const integer boundary = integer(1) << bit;
        pairs.emplace_back(boundary - 1, 1);
        pairs.emplace_back(boundary, 1);
    }
    for (const auto &[x, y] : pairs) {
        BOOST_TEST_CONTEXT("x=" << x << ", y=" << y) {
            const auto w = circuit.witness(x, y);
            BOOST_REQUIRE(circuit.system.is_satisfied(w));
            const auto a = native_element(x), b = native_element(y);
            BOOST_CHECK(circuit.sum.result.bits.read(w) == native_integer(a + b));
            BOOST_CHECK(circuit.difference.result.bits.read(w) == native_integer(a - b));
            BOOST_CHECK(circuit.negative.result.bits.read(w) == native_integer(-a));
            BOOST_CHECK(circuit.recovered.result.bits.read(w) == x);
            BOOST_CHECK(circuit.sum.carries.quotient.read(w) == (x + y >= p));
            BOOST_CHECK(circuit.difference.carries.quotient.read(w) == (x < y));
        }
    }
}

BOOST_AUTO_TEST_CASE(layout_is_deterministic_and_corrupt_auxiliaries_fail) {
    const native_circuit circuit, independent;
    BOOST_REQUIRE(circuit.system == independent.system);
    BOOST_CHECK((circuit.a.bits == fp::bit_range {1, 254}));
    BOOST_CHECK((circuit.b.bits == fp::bit_range {255, 254}));
    BOOST_CHECK_EQUAL(circuit.a.slack.first, 509U);
    BOOST_CHECK(circuit.recovered.carries.interior == independent.recovered.carries.interior);
    auto w = circuit.witness(0, 1);
    BOOST_REQUIRE(w[0].is_one());
    BOOST_REQUIRE(circuit.system.is_satisfied(w));
    for (const auto range : {circuit.a.slack, circuit.a.carries.interior, circuit.sum.result.bits,
                             circuit.sum.carries.quotient, circuit.difference.carries.quotient,
                             circuit.difference.carries.interior, circuit.negative.carries.interior}) {
        for (std::size_t i = 0; i < range.size; ++i) {
            auto &bit = w[range.first + i];
            const auto original = bit;
            bit = fp::scalar_type::one() - bit;
            BOOST_CHECK(!circuit.system.is_satisfied(w));
            bit = original;
        }
    }
}

BOOST_AUTO_TEST_CASE(invalid_ranges_fail_before_accessing_the_witness) {
    fp::system_type system;
    const auto bits = fp::reserve_word(system);
    BOOST_CHECK_THROW(fp::constrain(system, {0, 254}), std::invalid_argument);
    BOOST_CHECK_THROW(fp::constrain(system, {2, 254}), std::invalid_argument);
    BOOST_CHECK_THROW(fp::constrain(system, {1, 253}), std::invalid_argument);
    BOOST_CHECK_EQUAL(system.unknowns, 254U);
    const auto word = fp::constrain(system, bits);
    auto w = fp::make_witness(system);
    w.pop_back();
    const auto short_witness = w;
    BOOST_CHECK_THROW(fp::assign(w, word, 1), std::out_of_range);
    BOOST_CHECK(w == short_witness);
    w[bits.first] = fp::scalar_type(2);
    BOOST_CHECK_THROW(bits.read(w), std::invalid_argument);
    fp::system_type oversized {std::numeric_limits<std::size_t>::max() - 254, {}};
    BOOST_CHECK_THROW(fp::reserve_word(oversized), std::length_error);
    // The result word and its range check fit, but the final arithmetic carries do not.
    fp::system_type almost_full {std::numeric_limits<std::size_t>::max() - 515, system.constraints};
    const auto before = almost_full;
    BOOST_CHECK_THROW(fp::add(almost_full, word, word), std::length_error);
    BOOST_CHECK(almost_full == before);
}
