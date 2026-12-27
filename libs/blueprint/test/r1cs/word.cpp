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

#define BOOST_TEST_MODULE r1cs_word_test

#include <nil/blueprint/r1cs/word.hpp>

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <stdexcept>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

#include <boost/multiprecision/cpp_int.hpp>
#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/fields/babybear/base_field.hpp>
#include <nil/crypto3/algebra/fields/bls12/scalar_field.hpp>

namespace {
    namespace r1cs = nil::blueprint::r1cs;
    using nil::crypto3::zk::snark::r1cs_constraint_system;

    using field = nil::crypto3::algebra::fields::babybear_base_field;
    using large_field = nil::crypto3::algebra::fields::bls12_scalar_field<381>;
    using builder = r1cs::circuit_builder<field>;
    using variable = builder::variable_type;
    using value = builder::value_type;
    using bit = builder::bit_type;
    using system_type = r1cs_constraint_system<field>;
    using assignment = std::vector<value>;
    using byte = r1cs::uint8<field>;

    template<std::size_t Width>
    concept ValidWidth = requires { typename r1cs::word<Width, field>; };

    static_assert(!ValidWidth<0>);
    static_assert(byte::width == 8 && r1cs::uint16<field>::width == 16);
    static_assert(r1cs::uint32<field>::width == 32 && r1cs::uint64<field>::width == 64);
    static_assert(std::is_same_v<decltype(std::declval<byte>().bits()), byte::bits_type>);

    template<std::size_t Width>
    std::uint64_t read(const builder &witness, const r1cs::word<Width, field> &x) {
        static_assert(Width <= 64);
        std::uint64_t result = 0;
        for (std::size_t i = 0; i < Width; ++i) {
            result |= std::uint64_t{witness.value(x.bits()[i])} << i;
        }
        return result;
    }

    template<std::size_t Width>
    void check_sums(unsigned x, unsigned y) {
        using word = r1cs::word<Width, field>;
        const auto circuit = [](builder &b) {
            const auto a = word::from_field(b, variable{1});
            const auto c = word::from_field(b, variable{2});
            const std::array words{a, c};
            const auto start = b.num_variables();
            const auto low = word::add_many(b, words);
            if constexpr (Width + 1 < r1cs::arithmetic<field>::field_bits) {
                BOOST_CHECK_EQUAL(b.num_variables() - start, Width + 1);
            }
            const std::array five{a, c, a, c, a};
            return std::array{
                low, word::saturating_add_many(b, words), word::add_many(b, five),
                word::saturating_add_many(b, five)
            };
        };
        system_type cs;
        cs.primary_input_size = 2;
        builder constraints(cs);
        circuit(constraints);
        BOOST_REQUIRE(cs.is_valid());
        const assignment primary{x, y};
        assignment auxiliary;
        builder witness(primary, auxiliary);
        const auto [low, high, wrapped, saturated] = circuit(witness);
        const auto mask = (1U << Width) - 1;
        BOOST_CHECK_EQUAL(read(witness, low), (x + y) & mask);
        BOOST_CHECK_EQUAL(read(witness, high), std::min(x + y, mask));
        // Five maximum 30-bit inputs carry four into the next limb and exceed 2^32.
        const std::uint64_t total = 3ULL * x + 2ULL * y;
        BOOST_CHECK_EQUAL(read(witness, wrapped), total & mask);
        BOOST_CHECK_EQUAL(read(witness, saturated), std::min<std::uint64_t>(total, mask));
        BOOST_REQUIRE(cs.is_satisfied(primary, auxiliary));
        auxiliary.back() += value::one();
        BOOST_CHECK(!cs.is_satisfied(primary, auxiliary));
    }
} // namespace

BOOST_AUTO_TEST_SUITE(r1cs_word_test_suite)

    BOOST_AUTO_TEST_CASE(packed_32_bit_words_bind_one_public_output_with_expected_row_counts) {
        using word = r1cs::uint32<large_field>;
        using large_builder = r1cs::circuit_builder<large_field>;
        using scalar = large_builder::value_type;
        using wire = large_builder::variable_type;
        constexpr auto max = std::numeric_limits<std::uint32_t>::max();

        // Each private input costs 33 rows to decompose. The public output binding costs one.
        const auto check = [&](std::string_view name, std::size_t rows, std::uint32_t expected, auto operation,
                               std::size_t count = 2) {
            const auto circuit = [&](large_builder &b) {
                std::vector<word> inputs;
                for (std::size_t i = 0; i < count; ++i) {
                    inputs.push_back(word::from_field(b, wire{2 + i}));
                }
                b.assert_equal(operation(b, inputs), wire{1});
            };
            r1cs_constraint_system<large_field> cs;
            cs.primary_input_size = 1;
            cs.auxiliary_input_size = count;
            large_builder constraints(cs);
            circuit(constraints);
            BOOST_TEST_CONTEXT(name) {
                BOOST_REQUIRE(cs.is_valid());
                BOOST_CHECK_EQUAL(cs.num_constraints(), rows);
                const std::vector<scalar> primary{expected};
                std::vector<scalar> auxiliary(count, max);
                large_builder witness(primary, auxiliary);
                circuit(witness);
                BOOST_REQUIRE(cs.is_satisfied(primary, auxiliary));
                BOOST_CHECK(!cs.is_satisfied({scalar {expected} + scalar::one()}, auxiliary));
                auxiliary.front() -= scalar::one();
                BOOST_CHECK(!cs.is_satisfied(primary, auxiliary));
            }
        };

        const auto sum = [](auto &b, const auto &x) { return word::add_many(b, x).pack_le(); };
        check("add", 101, max - 1, [](auto &, const auto &x) { return (x[0] + x[1]).pack_le(); });
        check("add_many", 101, max - 1, sum);
        check("subtract", 101, 0, [](auto &, const auto &x) { return (x[0] - x[1]).pack_le(); });
        check("less_than", 101, 0, [](auto &, const auto &x) { return x[0].less_than(x[1]).expression(); });
        check("less_equal", 101, 1, [](auto &, const auto &x) { return x[0].less_equal(x[1]).expression(); });
        check("multiply", 133, 1, [](auto &, const auto &x) { return (x[0] * x[1]).pack_le(); });
        check("saturating_add", 133, max, [](auto &, const auto &x) { return x[0].saturating_add(x[1]).pack_le(); });
        check("saturating_add_many", 133, max,
              [](auto &b, const auto &x) { return word::saturating_add_many(b, x).pack_le(); });
        check("five operands", 202, max - 4, sum, 5);
    }

    BOOST_AUTO_TEST_CASE(exhaustive_three_bit_arithmetic_and_predicates) {
        using word = r1cs::word<3, field>;
        const auto circuit = [](builder &b) {
            const auto a = word::from_field(b, variable{1});
            const auto c = word::from_field(b, variable{2});
            const auto five = word::constant(b, 5);
            const auto less = a.less_than(c);
            const std::array predicates{less, a.less_equal(c), a.is_equal(c)};
            const std::array outputs{
                ~a,
                a & c,
                a | c,
                a ^ c,
                a + c,
                a - c,
                a * c,
                five + a,
                a - five,
                a * five,
                a.saturating_add(c),
                a.saturating_subtract(c),
                a.saturating_multiply(c),
                word::select(less, a, c),
                word::add_many(b, {a, c, a}),
                word::saturating_add_many(b, {a, c, a})
            };
            return std::pair{predicates, outputs};
        };
        system_type cs;
        cs.primary_input_size = 2;
        builder constraints(cs);
        circuit(constraints);
        BOOST_REQUIRE(cs.is_valid());
        for (unsigned x = 0; x < 8; ++x) {
            for (unsigned y = 0; y < 8; ++y) {
                const assignment primary{x, y};
                assignment auxiliary;
                builder witness(primary, auxiliary);
                const auto [predicates, outputs] = circuit(witness);
                BOOST_CHECK_EQUAL(witness.value(predicates[0]), x < y);
                BOOST_CHECK_EQUAL(witness.value(predicates[1]), x <= y);
                BOOST_CHECK_EQUAL(witness.value(predicates[2]), x == y);
                const std::array expected{
                    7U ^ x,
                    x & y,
                    x | y,
                    x ^ y,
                    (x + y) & 7,
                    (x - y) & 7,
                    (x * y) & 7,
                    (5 + x) & 7,
                    (x - 5) & 7,
                    (x * 5) & 7,
                    std::min(x + y, 7U),
                    x < y ? 0U : x - y,
                    std::min(x * y, 7U),
                    std::min(x, y),
                    (2 * x + y) & 7,
                    std::min(2 * x + y, 7U)
                };
                for (std::size_t i = 0; i < outputs.size(); ++i) {
                    BOOST_CHECK_EQUAL(read(witness, outputs[i]), expected[i]);
                }
                BOOST_REQUIRE(cs.is_satisfied(primary, auxiliary));
                if (x == 6 && y == 3) {
                    for (auto &v: auxiliary) {
                        v += value::one();
                        BOOST_CHECK(!cs.is_satisfied(primary, auxiliary));
                        v -= value::one();
                    }
                }
            }
        }
    }

    BOOST_AUTO_TEST_CASE(shifts_and_rotations_only_permute_or_zero_checked_bits) {
        using word = r1cs::word<5, field>;
        system_type cs;
        cs.primary_input_size = 2;
        builder b(cs);
        const auto x = b.bit(1);
        const auto y = b.bit(2);
        const word::bits_type digits{x, y.negated(), x.negated(), y, bit::constant(true)};
        const auto a = word::from_bits(b, digits);
        for (auto n: std::array<std::size_t, 7>{0, 1, 4, 5, 6, 15, std::numeric_limits<std::size_t>::max()}) {
            const auto left = (a << n).bits();
            const auto right = (a >> n).bits();
            const auto rotated_left = a.rotl(n).bits();
            const auto rotated_right = a.rotr(n).bits();
            for (std::size_t i = 0; i < word::width; ++i) {
                BOOST_CHECK(left[i] == (n <= i ? digits[i - n] : bit {}));
                BOOST_CHECK(right[i] == (n < 5 - i ? digits[i + n] : bit {}));
                BOOST_CHECK(rotated_left[i] == digits[(i + 5 - n % 5) % 5]);
                BOOST_CHECK(rotated_right[i] == digits[(i + n % 5) % 5]);
            }
        }
        BOOST_CHECK_EQUAL(cs.num_constraints(), 2U);
        BOOST_CHECK_EQUAL(cs.auxiliary_input_size, 0U);
    }

    BOOST_AUTO_TEST_CASE(checked_word_identities_need_no_additional_gates) {
        system_type cs;
        cs.primary_input_size = 1;
        builder b(cs);
        const auto x = byte::from_field(b, variable{1});
        const auto zero = byte::constant(b, 0);
        const auto one = byte::constant(b, 1);
        const auto rows = cs.num_constraints();
        const auto wires = b.num_variables();
        BOOST_CHECK((x + zero).bits() == x.bits());
        BOOST_CHECK((x - zero).bits() == x.bits());
        BOOST_CHECK((x * zero).bits() == zero.bits());
        BOOST_CHECK((x * one).bits() == x.bits());
        BOOST_CHECK((x - x).bits() == zero.bits());
        BOOST_CHECK(x.less_than(x) == bit {});
        r1cs::arithmetic ops(b);
        BOOST_CHECK(ops.less_than(x.bits(), 128) == x.bits().back().negated());
        BOOST_CHECK(ops.less_equal(x.bits(), 127) == x.bits().back().negated());
        const auto high = byte::constant(b, 128);
        auto flipped = x.bits();
        flipped.back() = flipped.back().negated();
        BOOST_CHECK(x.less_than(high) == flipped.back());
        BOOST_CHECK(x.less_equal(byte::constant(b, 127)) == flipped.back());
        BOOST_CHECK((x + high).bits() == flipped);
        BOOST_CHECK((x - high).bits() == flipped);
        BOOST_CHECK((x + x).bits() == (x << 1).bits());
        BOOST_CHECK_EQUAL(cs.num_constraints(), rows);
        BOOST_CHECK_EQUAL(b.num_variables(), wires);
    }

    BOOST_AUTO_TEST_CASE(constants_and_empty_sums_need_no_gates) {
        const auto circuit = [](builder &b) {
            const auto max = byte::constant(b, 255);
            const auto two = byte::constant(b, 2);
            BOOST_CHECK(max.less_than(two) == bit {});
            BOOST_CHECK(two.less_equal(max) == bit::constant(true));
            return std::array{
                max.wrapping_add(two),
                two.wrapping_subtract(max),
                max.wrapping_multiply(two),
                byte::add_many(b, {}),
                byte::saturating_add_many(b, {}),
                byte::add_many(b, {max}),
                byte::add_many(b, {max, two, two}),
                byte::saturating_add_many(b, {max, two, two})
            };
        };
        system_type cs;
        builder constraints(cs);
        circuit(constraints);
        BOOST_CHECK_EQUAL(cs.num_constraints(), 0U);
        BOOST_CHECK_EQUAL(cs.num_variables(), 0U);
        assignment auxiliary;
        builder b({}, auxiliary);
        const auto results = circuit(b);
        const std::array expected{1U, 3U, 254U, 0U, 0U, 255U, 3U, 255U};
        for (std::size_t i = 0; i < results.size(); ++i) {
            BOOST_CHECK_EQUAL(read(b, results[i]), expected[i]);
        }
        const auto limit = std::numeric_limits<std::uint64_t>::max();
        BOOST_CHECK_EQUAL(read(b, r1cs::uint64<field>::constant(b, limit)), limit);
        const boost::multiprecision::cpp_int one{1};
        using wide = r1cs::word<70, field>;
        const auto top = wide::constant(b, one << 69);
        BOOST_CHECK(b.value(top.bits()[69]));
        BOOST_CHECK(b.value(top.rotl(1).bits()[0]));
        BOOST_CHECK_THROW(wide::constant(b, one << 70), std::out_of_range);
        BOOST_CHECK_THROW(byte::constant(b, -1), std::invalid_argument);
        BOOST_CHECK_THROW(byte::constant(b, 256), std::out_of_range);
        BOOST_CHECK(auxiliary.empty());
    }

    BOOST_AUTO_TEST_CASE(multi_operand_sums_avoid_native_field_wraparound) {
        check_sums<1>(1, 1);
        check_sums<8>(37, 42);
        check_sums<8>(200, 255);
        // Both inputs fit, but their sum exceeds the 31-bit BabyBear modulus.
        check_sums<30>((1U << 30) - 1, (1U << 30) - 1);
    }

    BOOST_AUTO_TEST_CASE(canonical_word_conversions_and_zero_extension) {
        using wide = r1cs::uint64<field>;
        const variable x{1};
        system_type cs;
        cs.primary_input_size = 1;
        builder constraints(cs);
        const auto expanded = wide::from_field(constraints, x);
        BOOST_CHECK_THROW(expanded.pack_le(), std::invalid_argument);
        const assignment primary{-value::one()};
        assignment auxiliary;
        builder witness(primary, auxiliary);
        BOOST_CHECK_THROW(byte::from_field(witness, x), std::out_of_range);
        BOOST_CHECK(auxiliary.empty());
        const auto result = wide::from_field(witness, x);
        BOOST_CHECK_EQUAL(read(witness, result), 0x78000000U);
        BOOST_CHECK(cs.is_satisfied(primary, auxiliary));
        // A full-width word equal to the modulus would alias scalar zero without a canonicality check.
        using full = r1cs::word<31, field>;
        full::constant(constraints, field::modulus).pack_le();
        BOOST_CHECK(witness.evaluate(full::constant(witness, field::modulus).pack_le()).is_zero());
        BOOST_CHECK(!cs.is_satisfied(primary, auxiliary));
    }

    BOOST_AUTO_TEST_CASE(mixing_words_preserves_the_local_scope_and_matches_native_rotations) {
        using word = r1cs::uint32<large_field>;
        using large_builder = r1cs::circuit_builder<large_field>;
        using wire = large_builder::variable_type;
        const auto circuit = [](large_builder &b) {
            const auto x = word::from_field(b.scoped("mix"), wire{1});
            const auto partial = x.rotr(7) ^ x.rotr(18);
            const auto sigma = partial ^ (x >> 3);
            return word::add_many(b.scoped("mix"), {x, sigma, word::constant(b, 42)}).pack_le();
        };
        r1cs_constraint_system<large_field> cs;
        cs.primary_input_size = 1;
        std::size_t named = 0;
        large_builder constraints(cs, [&](std::string_view name, const auto &) {
            BOOST_CHECK(name == "mix");
            ++named;
        });
        const auto packed = circuit(constraints);
        BOOST_CHECK_EQUAL(named, cs.num_constraints());
        BOOST_REQUIRE(cs.is_valid());
        constexpr std::uint32_t input = 0xe36c985a;
        const std::vector<large_builder::value_type> primary{input};
        std::vector<large_builder::value_type> auxiliary;
        large_builder witness(primary, auxiliary);
        BOOST_CHECK(circuit(witness).terms == packed.terms);
        const std::uint32_t sigma = std::rotr(input, 7) ^ std::rotr(input, 18) ^ (input >> 3);
        BOOST_CHECK(witness.evaluate(packed) == large_builder::value_type {input + sigma + 42});
        BOOST_REQUIRE(cs.is_satisfied(primary, auxiliary));
        auxiliary.back() += large_builder::value_type::one();
        BOOST_CHECK(!cs.is_satisfied(primary, auxiliary));
    }

    BOOST_AUTO_TEST_CASE(rejects_wrong_lengths_foreign_bits_and_guards_before_wiring) {
        system_type cs, other;
        cs.primary_input_size = other.primary_input_size = 1;
        builder b(cs), foreign(other);
        const auto local = byte::from_field(b, variable{1});
        const auto outsider = foreign.bit(1);
        byte::bits_type digits{};
        digits.back() = outsider;
        const auto remote = byte::from_bits(foreign, digits);
        const auto rows = cs.num_constraints();
        const auto wires = b.num_variables();
        BOOST_CHECK_THROW(byte::from_bits(b, {}), std::invalid_argument);
        BOOST_CHECK_THROW(byte::from_bits(b, digits), std::invalid_argument);
        BOOST_CHECK_THROW(local + remote, std::invalid_argument);
        BOOST_CHECK_THROW(local & remote, std::invalid_argument);
        BOOST_CHECK_THROW(local.less_equal(remote), std::invalid_argument);
        BOOST_CHECK_THROW(byte::select(outsider, local, local), std::invalid_argument);
        BOOST_CHECK_THROW(byte::select(bit {}, local, remote), std::invalid_argument);
        BOOST_CHECK_THROW(byte::add_many(b, {local, local, remote}), std::invalid_argument);
        BOOST_CHECK_THROW(byte::saturating_add_many(b, {local, local, remote}), std::invalid_argument);
        BOOST_CHECK_EQUAL(cs.num_constraints(), rows);
        BOOST_CHECK_EQUAL(b.num_variables(), wires);
    }

BOOST_AUTO_TEST_SUITE_END()
