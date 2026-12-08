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
    using fp = zk::snark::reductions::r1cs_gg_ppzksnark_bqs_fp<>;
    using base_field = algebra::fields::alt_bn128_base_field<254>;
    using integer = fp::integer_type;

    struct field_of_five : algebra::fields::field<3> {
        static constexpr integral_type modulus = 5;
    };
    using small_fp = zk::snark::reductions::r1cs_gg_ppzksnark_bqs_fp<field_of_five, 2>;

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
    void exhaust_small_operation(Emit emit, Expected expected, unsigned right_input_count = 5) {
        fp::system_type system;
        const auto a = small_fp::constrain(system, small_fp::reserve_word(system));
        const auto b = small_fp::constrain(system, small_fp::reserve_word(system));
        const auto op = emit(system, a, b);
        auto w = small_fp::make_witness(system);
        for (unsigned x = 0; x < 5; ++x) {
            for (unsigned y = 0; y < right_input_count; ++y) {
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
        const fp::product_operation product = fp::multiply(system, a, b);

        fp::witness_type witness(const integer &x, const integer &y) const {
            auto w = fp::make_witness(system);
            fp::assign(w, a, x);
            fp::assign(w, b, y);
            fp::assign(w, sum);
            fp::assign(w, difference);
            fp::assign(w, negative);
            fp::assign(w, recovered);
            fp::assign(w, product);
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

    // Change one witness bit, evaluate the rows directly, then restore the original assignment.
    void check_flipped_bit(const fp::system_type &system, fp::witness_type &witness, std::size_t slot) {
        const auto original = witness[slot];
        witness[slot] = fp::scalar_type::one() - original;
        BOOST_TEST_CONTEXT("flipped witness slot " << slot) {
            BOOST_CHECK(!system.is_satisfied(witness));
        }
        witness[slot] = original;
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
    // Negation depends only on x, so one value for the unused input suffices.
    exhaust_small_operation([](auto &s, const auto &a, const auto &) { return small_fp::negate(s, a); },
                            [](unsigned x, unsigned) { return (5 - x) % 5; }, 1);
}

BOOST_AUTO_TEST_CASE(public_word_accepts_exactly_one_bit_pattern) {
    for (unsigned fixed = 0; fixed < 5; ++fixed) {
        fp::system_type system;
        const auto word = small_fp::constant(system, fixed);
        auto w = small_fp::make_witness(system);
        // Write the raw three bits so the rows also see noncanonical candidates 5, 6, and 7.
        for (unsigned candidate = 0; candidate < 8; ++candidate) {
            word.bits.write(w, candidate);
            BOOST_CHECK_EQUAL(system.is_satisfied(w), candidate == fixed);
        }
    }
    fp::system_type system;
    BOOST_CHECK_THROW(small_fp::constant(system, -1), std::invalid_argument);
    BOOST_CHECK_THROW(small_fp::constant(system, 5), std::invalid_argument);
    BOOST_CHECK(system == fp::system_type {});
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
                                                    {r - 1, 1}, {r, 0}, {0, r}, {r, p - 1}, {r, r}};
    for (unsigned bit : {64, 128, 192}) {
        const integer boundary = integer(1) << bit;
        pairs.emplace_back(boundary - 1, 1);
        pairs.emplace_back(boundary, 1);
        pairs.emplace_back(boundary - 1, boundary + 1);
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
            BOOST_CHECK(circuit.product.result.bits.read(w) == native_integer(a * b));
            BOOST_CHECK(circuit.product.quotient.read(w) == (x * y) / p);
            BOOST_CHECK(circuit.sum.carries.quotient.read(w) == (x + y >= p));
            BOOST_CHECK(circuit.difference.carries.quotient.read(w) == (x < y));
        }
    }
}

BOOST_AUTO_TEST_CASE(product_columns_fit_the_scalar_field_for_every_encoded_carry) {
    fp::system_type system;
    const auto a = fp::constrain(system, fp::reserve_word(system));
    const auto initial_rows = system.num_constraints();
    const auto initial_bits = system.unknowns;
    const auto square = fp::multiply(system, a, a);
    const std::array<unsigned, 7> products_per_column {1, 2, 3, 4, 3, 2, 1};
    BOOST_REQUIRE_EQUAL(system.num_constraints(), initial_rows + 4 + products_per_column.size());
    for (std::size_t j = 0; j < products_per_column.size(); ++j) {
        BOOST_CHECK_EQUAL(system.constraints[initial_rows + 4 + j].products.size(), products_per_column[j]);
    }
    BOOST_CHECK_EQUAL(square.quotient.size, 254U);
    BOOST_REQUIRE_EQUAL(square.carries.size(), 6U);
    for (const auto &carry : square.carries) {
        BOOST_CHECK_EQUAL(carry.size, 68U);
    }
    BOOST_CHECK_EQUAL(system.unknowns - initial_bits, 511U + 254U + 6U * 68U);

    const integer radix = integer(1) << 64;
    const integer bias = integer(1) << (fp::product_carry_bits - 1);
    const integer max_digit = radix - 1;
    // The difference of two nonnegative convolution columns has magnitude at most four full limb products.
    const integer max_difference = 4 * max_digit * max_digit + max_digit;
    const integer honest_carry_bound = 4 * max_digit + 1;
    BOOST_CHECK(max_difference + honest_carry_bound <= radix * honest_carry_bound);
    BOOST_CHECK(honest_carry_bound < bias);
    const integer residual_bound = integer(1) << 133;
    BOOST_CHECK(max_difference + (radix + 1) * bias < residual_bound);
    BOOST_CHECK(residual_bound < algebra::fields::field_characteristic<fp::scalar_field_type>());
}

BOOST_AUTO_TEST_CASE(product_rows_bind_the_quotient_signed_carries_and_remainder) {
    const native_circuit circuit;
    const integer r = algebra::fields::field_characteristic<fp::scalar_field_type>();
    const auto &op = circuit.product;
    auto w = circuit.witness(r, r);
    BOOST_REQUIRE(circuit.system.is_satisfied(w));
    const integer bias = integer(1) << (fp::product_carry_bits - 1);
    BOOST_CHECK(op.carries[0].read(w) > bias);
    BOOST_CHECK(op.carries[1].read(w) < bias);
    for (std::size_t offset : {0, 64, 128, 192, 253}) {
        check_flipped_bit(circuit.system, w, op.quotient.first + offset);
    }
    for (const auto &carry : op.carries) {
        check_flipped_bit(circuit.system, w, carry.first);
        check_flipped_bit(circuit.system, w, carry.first + carry.size - 1);
    }

    // r*1 has remainder r in Fp. Supply zero with its own valid range witness to try the Fr alias.
    w = circuit.witness(r, 1);
    BOOST_REQUIRE(circuit.system.is_satisfied(w));
    fp::assign(w, op.result, 0);
    BOOST_CHECK(!circuit.system.is_satisfied(w));

    // Only the highest product column distinguishes L^3 * L^3 from a zero quotient and remainder.
    const integer high_limb = integer(1) << 192;
    w = circuit.witness(high_limb, high_limb);
    BOOST_REQUIRE(circuit.system.is_satisfied(w));
    fp::assign(w, op.result, 0);
    op.quotient.write(w, 0);
    for (const auto &carry : op.carries) {
        carry.write(w, bias);
    }
    BOOST_CHECK(!circuit.system.is_satisfied(w));
}

BOOST_AUTO_TEST_CASE(required_inverse_matches_native_fp_and_binds_the_result) {
    fp::system_type system;
    const auto a = fp::constrain(system, fp::reserve_word(system));
    const auto inverse = fp::inverse(system, a);
    auto w = fp::make_witness(system);
    const integer p = algebra::fields::field_characteristic<base_field>();
    const integer r = algebra::fields::field_characteristic<fp::scalar_field_type>();
    const std::vector<integer> inputs {1, 2, integer(1) << 64, (integer(1) << 192) - 1, r, p - 1};
    for (const auto &x : inputs) {
        fp::assign(w, a, x);
        fp::assign(w, inverse);
        BOOST_REQUIRE(system.is_satisfied(w));
        const integer result = inverse.result.bits.read(w);
        BOOST_CHECK(result == native_integer(native_element(x).inversed()));
        BOOST_CHECK(x * result == 1 + p * inverse.quotient.read(w));
    }
    fp::assign(w, inverse.result, 0);
    BOOST_CHECK(!system.is_satisfied(w));

    fp::assign(w, a, 0);
    const auto before = w;
    BOOST_CHECK_THROW(fp::assign(w, inverse), std::invalid_argument);
    BOOST_CHECK(w == before);
}

BOOST_AUTO_TEST_CASE(exhaustive_small_required_inverse_assignments) {
    using single_limb_fp = zk::snark::reductions::r1cs_gg_ppzksnark_bqs_fp<field_of_five, 3>;
    fp::system_type system;
    const auto a = single_limb_fp::constrain(system, single_limb_fp::reserve_word(system));
    const auto inverse = single_limb_fp::inverse(system, a);
    BOOST_REQUIRE(inverse.carries.empty());
    auto w = single_limb_fp::make_witness(system);
    for (unsigned x = 0; x < 5; ++x) {
        single_limb_fp::assign(w, a, x);
        if (x != 0) {
            single_limb_fp::assign(w, inverse);
            BOOST_REQUIRE(system.is_satisfied(w));
        }
        unsigned solutions = 0;
        for (unsigned candidate = 0; candidate < 5; ++candidate) {
            single_limb_fp::assign(w, inverse.result, candidate);
            for (unsigned q = 0; q < (1U << inverse.quotient.size); ++q) {
                inverse.quotient.write(w, q);
                if (system.is_satisfied(w)) {
                    ++solutions;
                    BOOST_CHECK_EQUAL(x * candidate, 1U + 5U * q);
                }
            }
        }
        BOOST_CHECK_EQUAL(solutions, unsigned(x != 0));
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
            check_flipped_bit(circuit.system, w, range.first + i);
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

    // Run out of slots in the last product carry, after the quotient and canonical output already fit.
    fp::system_type almost_full_product {std::numeric_limits<std::size_t>::max() - 1173, system.constraints};
    const auto before_product = almost_full_product;
    BOOST_CHECK_THROW(fp::multiply(almost_full_product, word, word), std::length_error);
    BOOST_CHECK(almost_full_product == before_product);

    const auto square = fp::multiply(system, word, word);
    auto truncated = fp::make_witness(system);
    fp::assign(truncated, word, 2);
    truncated.pop_back();
    const auto before_assign = truncated;
    BOOST_CHECK_THROW(fp::assign(truncated, square), std::out_of_range);
    BOOST_CHECK(truncated == before_assign);
}

BOOST_AUTO_TEST_CASE(exhaustive_modular_checks_on_small_words) {
    for (unsigned width : {1U, 2U}) {
        fp::system_type system;
        const auto x = small_fp::reserve_word(system), y = small_fp::reserve_word(system);
        const auto op = small_fp::constrain_modular(system, {{{1, x, x}, {-1, y}, {1}}}, width);
        // The whole integer residual fits in Fr, so the quotient row is sufficient on this field.
        BOOST_REQUIRE(op.groups.empty());
        auto w = small_fp::make_witness(system);
        const auto q = op.reductions.front().quotient;
        for (unsigned a = 0; a < 8; ++a) {
            for (unsigned b = 0; b < 8; ++b) {
                x.write(w, a);
                y.write(w, b);
                const bool valid = (a * a + 1) % 5 == b % 5;
                unsigned solutions = 0;
                for (unsigned k = 0; k < (1U << q.size); ++k) {
                    q.write(w, k);
                    solutions += system.is_satisfied(w);
                }
                BOOST_CHECK_EQUAL(solutions, unsigned(valid));
                if (valid) {
                    small_fp::assign(w, op);
                    BOOST_CHECK(system.is_satisfied(w));
                }
            }
        }
    }

    // Two one-bit BN254 operands keep *all* quotient and shared carry assignments exhaustible.
    // The equations are r*(a-b) = 0 and r*(b-a) = 0 modulo p, with solutions exactly a=b.
    fp::system_type system;
    const auto a = fp::reserve_bits(system, 1), b = fp::reserve_bits(system, 1);
    const integer r = algebra::fields::field_characteristic<fp::scalar_field_type>();
    const auto op = fp::constrain_modular(system, {{{r, a}, {-r, b}}, {{r, b}, {-r, a}}});
    BOOST_REQUIRE_EQUAL(op.groups.size(), 1U);
    BOOST_REQUIRE_LT(system.unknowns, 16U);
    auto w = fp::make_witness(system);
    std::array<unsigned, 4> solutions {};
    for (unsigned mask = 0; mask < (1U << system.unknowns); ++mask) {
        fp::bit_range {1, system.unknowns}.write(w, mask);
        solutions[mask & 3U] += system.is_satisfied(w);
    }
    BOOST_CHECK((solutions == std::array<unsigned, 4> {1, 0, 0, 1}));
}

BOOST_AUTO_TEST_CASE(grouped_bn254_congruences_share_left_limbs_and_reject_scalar_alias) {
    const integer p = algebra::fields::field_characteristic<base_field>();
    const integer r = algebra::fields::field_characteristic<fp::scalar_field_type>();
    fp::system_type inputs;
    const auto x = fp::reserve_word(inputs), y = fp::reserve_word(inputs), v = fp::reserve_word(inputs);
    const auto z = fp::reserve_word(inputs), t = fp::reserve_word(inputs);
    const std::vector<fp::modular_equation> eqs {{{p + 1, x, y}, {2, x, v}, {-1, z}}, {{1, x, v}, {p - r, y}, {-1, t}}};
    fp::system_type automatic = inputs;
    const auto chosen = fp::constrain_modular(automatic, eqs);
    for (unsigned width : {1U, 2U}) {
        auto system = inputs;
        const auto op = fp::constrain_modular(system, eqs, width);
        BOOST_REQUIRE_EQUAL(op.groups.size(), 1U);
        BOOST_REQUIRE_EQUAL(system.num_constraints(), 3U);
        BOOST_REQUIRE_EQUAL(system.max_products_per_constraint(), fp::word_bits / width);
        BOOST_TEST_MESSAGE("Grouped BN254, " << width << "-bit limbs: " << system.unknowns - inputs.unknowns
                                             << " auxiliary bits, " << system.num_constraints() << " rows, widest "
                                             << system.max_products_per_constraint() << " products");
        if (width == chosen.limb_bits) {
            BOOST_CHECK(automatic == system);
        } else {
            BOOST_CHECK_LE(automatic.unknowns, system.unknowns);    // Both layouts have three rows here.
        }
        auto w = fp::make_witness(system);
        // x represents 3 modulo p. Exercise the high bits of both operands and both output equations.
        x.write(w, p + 3);
        y.write(w, p - 2);
        v.write(w, r);
        z.write(w, native_integer(native_element(3) * (native_element(p - 2) + native_element(r).doubled())));
        t.write(w,
                native_integer(native_element(3) * native_element(r) + native_element(p - r) * native_element(p - 2)));
        fp::assign(w, op);
        BOOST_REQUIRE(system.is_satisfied(w));
        for (const auto &reduction : op.reductions) {
            check_flipped_bit(system, w, reduction.quotient.first);
        }
        check_flipped_bit(system, w, op.groups.front().carry.first);

        // With x=r, y=1 and quotients (0,1), the residuals are (r,-r). Their unshifted sum is zero.
        w = fp::make_witness(system);
        x.write(w, r);
        y.write(w, 1);
        op.reductions[1].quotient.write(w, 1);
        // The group numerator fits in Fr. Even the carry giving the smallest nonnegative remainder fails.
        const auto &group = op.groups.front();
        const auto &row = system.constraints.back();
        auto numerator = -row.c.evaluate(w);
        for (const auto &[a, b] : row.products) {
            numerator += a.evaluate(w) * b.evaluate(w);
        }
        const integer g(numerator.to_integral().backend().to_cpp_int());
        const integer radix = integer(1) << group.modulus_bits;
        BOOST_REQUIRE(g % radix != 0);
        group.carry.write(w, g / radix);
        const auto forged = w;
        BOOST_CHECK_THROW(fp::assign(w, op), std::invalid_argument);
        BOOST_CHECK(w == forged);
        BOOST_CHECK(!system.is_satisfied(w));
        system.constraints.pop_back();    // Both individual quotient rows accept the very same witness.
        BOOST_CHECK(system.is_satisfied(w));
    }
}

BOOST_AUTO_TEST_CASE(modular_groups_split_on_integer_bounds_and_product_capacity) {
    fp::system_type system;
    const auto x = fp::reserve_word(system);
    // Repeated equations have the same support, but each residual gets its own binary offset.
    const std::vector<fp::modular_equation> linear(40, {{1, x}});
    const auto packed = fp::constrain_modular(system, linear);
    BOOST_REQUIRE_GT(packed.groups.size(), 1U);
    auto w = fp::make_witness(system);
    fp::assign(w, packed);
    BOOST_CHECK(system.is_satisfied(w));
    check_flipped_bit(system, w, packed.groups.back().carry.first);

    fp::system_type inputs;
    const auto selector = fp::reserve_bits(inputs, 1);
    std::vector<fp::modular_equation> eqs(2);
    for (unsigned i = 0; i < 9; ++i) {
        eqs[i / 5].push_back({1, fp::reserve_word(inputs), selector});
    }
    auto separate = inputs;
    const auto narrow = fp::constrain_modular(separate, eqs, 1);
    BOOST_REQUIRE_EQUAL(narrow.groups.size(), 2U);    // The two groups together would require 9*254 products.
    BOOST_CHECK_EQUAL(separate.max_products_per_constraint(), 5U * fp::word_bits);
    eqs[0].insert(eqs[0].end(), eqs[1].begin(), eqs[1].end());
    eqs.resize(1);
    auto automatic = inputs;
    const auto wider = fp::constrain_modular(automatic, eqs);
    BOOST_REQUIRE_EQUAL(wider.limb_bits, 2U);
    BOOST_CHECK_EQUAL(automatic.max_products_per_constraint(), 9U * fp::word_bits / 2);
    BOOST_CHECK_THROW(fp::constrain_modular(inputs, eqs, 1), std::invalid_argument);
    BOOST_CHECK(inputs.constraints.empty());
    BOOST_CHECK_EQUAL(inputs.unknowns, 9U * fp::word_bits + 1);
}
