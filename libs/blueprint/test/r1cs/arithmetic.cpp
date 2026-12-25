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

#define BOOST_TEST_MODULE r1cs_arithmetic_test

#include <nil/blueprint/r1cs/arithmetic.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <stdexcept>
#include <tuple>
#include <vector>

#include <boost/multiprecision/cpp_int.hpp>
#include <boost/multiprecision/integer.hpp>
#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/fields/babybear/base_field.hpp>
#include <nil/crypto3/algebra/fields/bls12/scalar_field.hpp>

namespace {
    namespace r1cs = nil::blueprint::r1cs;
    using nil::crypto3::zk::snark::r1cs_constraint_system;

    using small_field = nil::crypto3::algebra::fields::babybear_base_field;
    using large_field = nil::crypto3::algebra::fields::bls12_scalar_field<381>;
    using builder = r1cs::circuit_builder<small_field>;
    using system_type = r1cs_constraint_system<small_field>;
    using value = builder::value_type;
    using variable = builder::variable_type;
    using bit = builder::bit_type;
    using bits = std::vector<bit>;
    using assignment = std::vector<value>;

    template<typename Bound>
    concept AcceptedBound = requires(r1cs::arithmetic<small_field> &op, const bits &a, const Bound &bound)
    {
        op.less_than(a, bound);
        op.assert_less_equal(a, bound);
    };
    static_assert(AcceptedBound<std::uint64_t>);
    static_assert(AcceptedBound<large_field::integral_type>);
    static_assert(AcceptedBound<decltype(value{1}.to_integral())>);
    static_assert(AcceptedBound<bit[2]>); // Uses the two-word overload.
    static_assert(!AcceptedBound<value::data_type>);
    static_assert(!AcceptedBound<large_field::value_type::data_type>);
    static_assert(!AcceptedBound<bool>);

    template<typename Builder>
    auto input_bits(Builder &b, std::size_t first, std::size_t width) {
        std::vector<typename Builder::bit_type> out;
        for (std::size_t i = 0; i < width; ++i) {
            out.push_back(b.bit(first + i));
        }
        return out;
    }

    template<typename Field>
    void check_canonical() {
        using field_builder = r1cs::circuit_builder<Field>;
        using wire = typename field_builder::variable_type;
        using scalar = typename field_builder::value_type;
        using integer = typename Field::integral_type;
        constexpr auto width = r1cs::arithmetic<Field>::field_bits;
        r1cs_constraint_system<Field> cs;
        cs.primary_input_size = 1;
        field_builder constraints(cs);
        r1cs::arithmetic decompose(constraints);
        decompose.unpack_le(wire{1}, width);
        BOOST_REQUIRE(cs.is_valid());

        // Build the very same rows from supplied bits so that even a forged x+p has correctly
        // computed comparison witnesses. The field equation alone accepts this noncanonical value.
        const auto pack = [&](field_builder &b) {
            r1cs::arithmetic op(b);
            const auto digits = input_bits(b, 2, width);
            const auto sum = op.pack_le(digits);
            b.assert_equal(sum, wire{1});
            return sum;
        };
        r1cs_constraint_system<Field> from_bits;
        from_bits.primary_input_size = 1;
        from_bits.auxiliary_input_size = width;
        field_builder packing(from_bits);
        pack(packing);
        BOOST_REQUIRE(from_bits.is_valid());
        BOOST_REQUIRE(cs == from_bits);

        for (auto v: std::array<scalar, 3>{scalar::zero(), scalar::one(), -scalar::one()}) {
            const std::vector<scalar> primary{v};
            std::vector<scalar> auxiliary;
            field_builder witness(primary, auxiliary);
            r1cs::arithmetic op(witness);
            const auto digits = op.unpack_le(wire{1}, width);
            BOOST_CHECK(cs.is_satisfied(primary, auxiliary));
            const auto canonical = v.to_integral();
            for (std::size_t i = 0; i < width; ++i) {
                BOOST_CHECK(witness.value(digits[i]) == boost::multiprecision::bit_test(canonical, i));
            }
        }
        for (unsigned offset: {0U, 1U}) {
            const std::vector<scalar> primary{offset};
            const integer alias = Field::modulus + offset;
            std::vector<scalar> auxiliary;
            for (std::size_t i = 0; i < width; ++i) {
                auxiliary.emplace_back(boost::multiprecision::bit_test(alias, i));
            }
            field_builder witness(primary, auxiliary);
            const auto sum = pack(witness);
            BOOST_REQUIRE(witness.evaluate(sum) == primary[0]);
            BOOST_REQUIRE_EQUAL(auxiliary.size(), cs.auxiliary_input_size);
            BOOST_CHECK(!cs.is_satisfied(primary, auxiliary));
        }
    }

    void check_tampering(const system_type &cs, const assignment &primary, assignment auxiliary) {
        BOOST_REQUIRE(cs.is_satisfied(primary, auxiliary));
        for (auto &v: auxiliary) {
            v += value::one();
            BOOST_CHECK(!cs.is_satisfied(primary, auxiliary));
            v -= value::one();
        }
    }

    std::uint64_t read_le(const builder &witness, const bits &digits) {
        std::uint64_t result = 0;
        for (std::size_t i = 0; i < digits.size(); ++i) {
            result |= std::uint64_t{witness.value(digits[i])} << i;
        }
        return result;
    }
} // namespace

BOOST_AUTO_TEST_SUITE(r1cs_arithmetic_test_suite)

    BOOST_AUTO_TEST_CASE(full_width_decompositions_require_canonical_field_representatives) {
        static_assert(r1cs::arithmetic<small_field>::field_bits == 31);
        static_assert(r1cs::arithmetic<large_field>::field_bits == 255);
        check_canonical<small_field>();
        check_canonical<large_field>();
    }

    BOOST_AUTO_TEST_CASE(ranges_and_repeated_complemented_bits) {
        const auto circuit = [](builder &b) {
            r1cs::arithmetic op(b);
            const auto x = b.bit(1);
            const std::array digits{x, x.negated(), x, bit::constant(true)};
            b.assert_equal(op.pack_le(digits), variable{2});
            op.assert_range(variable{2}, 4);
        };
        system_type cs;
        cs.primary_input_size = 2;
        builder constraints(cs);
        circuit(constraints);
        BOOST_REQUIRE(cs.is_valid());
        for (unsigned x: {0U, 1U}) {
            const assignment primary{x, x ? 13U : 10U};
            assignment auxiliary;
            builder witness(primary, auxiliary);
            circuit(witness);
            check_tampering(cs, primary, auxiliary);
            BOOST_CHECK(!cs.is_satisfied({x, 16}, auxiliary));
        }
        const assignment primary{16};
        assignment auxiliary;
        builder witness(primary, auxiliary);
        r1cs::arithmetic op(witness);
        BOOST_CHECK_THROW(op.assert_range(variable {1}, 4), std::out_of_range);
        BOOST_CHECK(auxiliary.empty());
    }

    BOOST_AUTO_TEST_CASE(exhaustive_carry_borrow_product_and_comparison) {
        for (std::size_t width: {1U, 4U}) {
            const unsigned limit = 1U << width;
            const auto circuit = [width](builder &b) {
                r1cs::arithmetic op(b);
                const auto a = op.unpack_le(variable{1}, width);
                const auto c = op.unpack_le(variable{2}, width);
                const auto input = b.bit(3);
                const auto sum = op.add(a, c, input);
                const auto diff = op.subtract(a, c, input);
                const auto product = op.multiply(a, c);
                const auto lt = op.less_than(a, c);
                const auto le = op.less_equal(a, c);
                const auto below = op.less_than(a, 7);
                const auto at_most = op.less_equal(a, 7);
                return std::array{
                    op.pack_le(sum.bits), sum.carry.expression(), op.pack_le(diff.bits),
                    diff.borrow.expression(), op.pack_le(product), lt.expression(),
                    le.expression(), below.expression(), at_most.expression()
                };
            };
            system_type cs;
            cs.primary_input_size = 3;
            builder constraints(cs);
            const auto shape = circuit(constraints);
            BOOST_REQUIRE(cs.is_valid());
            for (unsigned x = 0; x < limit; ++x) {
                for (unsigned y = 0; y < limit; ++y) {
                    for (unsigned carry: {0U, 1U}) {
                        const assignment primary{x, y, carry};
                        assignment auxiliary;
                        builder witness(primary, auxiliary);
                        const auto result = circuit(witness);
                        BOOST_REQUIRE(result == shape);
                        BOOST_REQUIRE(cs.is_satisfied(primary, auxiliary));
                        const std::array<value, 9> expected{
                            (x + y + carry) % limit,
                            x + y + carry >= limit,
                            (x + limit - y - carry) % limit,
                            x < y + carry,
                            x * y,
                            x < y,
                            x <= y,
                            x < 7,
                            x <= 7
                        };
                        for (std::size_t i = 0; i < expected.size(); ++i) {
                            BOOST_CHECK(witness.evaluate(result[i]) == expected[i]);
                        }
                        if (x == limit - 1 && y == 1 && carry == 1) {
                            check_tampering(cs, primary, auxiliary);
                        }
                    }
                }
            }
        }
    }

    BOOST_AUTO_TEST_CASE(unsigned_words_can_exceed_the_field_width) {
        const auto circuit = [](builder &b) {
            r1cs::arithmetic op(b);
            const auto a = input_bits(b, 1, 32);
            const auto c = input_bits(b, 33, 32);
            const auto carry = b.bit(65);
            const auto product = op.multiply(a, c);
            const auto sum = op.add(a, c, carry);
            const auto diff = op.subtract(a, c, carry.negated());
            const auto at_most = op.less_equal(product, std::numeric_limits<std::uint64_t>::max());
            return std::tuple{product, sum, diff, at_most, op.less_than(a, c), op.less_equal(a, c)};
        };
        system_type cs;
        cs.primary_input_size = 65;
        builder constraints(cs);
        circuit(constraints);
        BOOST_REQUIRE(cs.is_valid());
        const auto check = [&](std::uint64_t x, std::uint64_t y, bool carry) {
            assignment primary;
            for (auto word: {x, y}) {
                for (unsigned i = 0; i < 32; ++i) {
                    primary.emplace_back((word >> i) & 1);
                }
            }
            primary.emplace_back(carry);
            assignment auxiliary;
            builder witness(primary, auxiliary);
            const auto [product, sum, diff, fits, lt, le] = circuit(witness);
            BOOST_REQUIRE(cs.is_satisfied(primary, auxiliary));
            BOOST_REQUIRE_EQUAL(product.size(), 64U);
            BOOST_CHECK_EQUAL(read_le(witness, product), x * y);
            const auto total = x + y + carry;
            const auto subtrahend = y + !carry;
            BOOST_CHECK_EQUAL(read_le(witness, sum.bits), static_cast<std::uint32_t>(total));
            BOOST_CHECK_EQUAL(witness.value(sum.carry), total > std::numeric_limits<std::uint32_t>::max());
            BOOST_CHECK_EQUAL(read_le(witness, diff.bits), static_cast<std::uint32_t>(x - subtrahend));
            BOOST_CHECK_EQUAL(witness.value(diff.borrow), x < subtrahend);
            BOOST_CHECK(witness.value(fits));
            BOOST_CHECK_EQUAL(witness.value(lt), x < y);
            BOOST_CHECK_EQUAL(witness.value(le), x <= y);
            if (x == y) {
                check_tampering(cs, primary, auxiliary);
            }
        };
        // BabyBear leaves partial high limbs after 29-bit additions and 15-bit products.
        check(0xffffffffU, 0xffffffffU, false);
        check(0x1fffffffU, 0, true);
        check(0x20000000U, 0, false);
        check(0, 0xffffffffU, false);
        check(0x40008001U, 0x80004003U, true);
    }

    BOOST_AUTO_TEST_CASE(strict_and_inclusive_assertions) {
        const auto check = [](auto predicate, auto expected) {
            const auto circuit = [&](builder &b) {
                r1cs::arithmetic op(b);
                const auto a = op.unpack_le(variable{1}, 3);
                const auto c = op.unpack_le(variable{2}, 3);
                predicate(op, a, c);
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
                    circuit(witness);
                    BOOST_CHECK(cs.is_satisfied(primary, auxiliary) == expected(x, y));
                }
            }
        };
        check([](auto &op, const auto &a, const auto &c) { op.assert_less_than(a, c); },
              [](auto x, auto y) { return x < y; });
        check([](auto &op, const auto &a, const auto &c) { op.assert_less_equal(a, c); },
              [](auto x, auto y) { return x <= y; });
        const boost::multiprecision::cpp_int base{4};
        static_assert(AcceptedBound<decltype(base + 1)>);
        check([&](auto &op, const auto &a, const auto &) { op.assert_less_than(a, base + 1); },
              [](auto x, auto) { return x < 5; });
        check([](auto &op, const auto &a, const auto &) { op.assert_less_equal(a, value{5}.to_integral()); },
              [](auto x, auto) { return x <= 5; });
        for (auto bound: {0U, 1U, 5U, 7U, 8U}) {
            check([&](auto &op, const auto &a, const auto &) { op.assert_less_than(a, bound); },
                  [&](auto x, auto) { return x < bound; });
            check([&](auto &op, const auto &a, const auto &) { op.assert_less_equal(a, bound); },
                  [&](auto x, auto) { return x <= bound; });
        }
    }

    BOOST_AUTO_TEST_CASE(integer_bounds_are_stable_when_the_builder_updates_the_counter) {
        const auto check = [](std::size_t bound, auto compare) {
            const auto circuit = [&](bool alias) {
                system_type cs;
                cs.auxiliary_input_size = bound;
                builder b(cs);
                r1cs::arithmetic op(b);
                const auto a = input_bits(b, 1, 5);
                compare(op, a, alias ? cs.auxiliary_input_size : bound);
                return cs;
            };
            BOOST_CHECK(circuit(true) == circuit(false));
        };
        check(5, [](auto &op, auto &a, auto &n) { op.less_than(a, n); });
        check(6, [](auto &op, auto &a, auto &n) { op.less_equal(a, n); });
        check(13, [](auto &op, auto &a, auto &n) { op.assert_less_than(a, n); });
        check(6, [](auto &op, auto &a, auto &n) { op.assert_less_equal(a, n); });
    }

    BOOST_AUTO_TEST_CASE(conditional_swap_and_non_power_of_two_lookup) {
        const std::array<value, 5> table{7, 3, 9, 0, 4};
        const auto circuit = [&](builder &b) {
            auto child = b.scoped("table");
            r1cs::arithmetic op(child);
            const auto index = op.unpack_le(variable{1}, 3);
            const auto item = op.lookup(index, table);
            const auto [left, right] = op.conditional_swap(index.front().negated(), item, variable{2});
            return std::array{left, right};
        };
        system_type cs;
        cs.primary_input_size = 2;
        builder constraints(cs);
        const auto output = circuit(constraints);
        BOOST_REQUIRE(cs.is_valid());
        for (unsigned i = 0; i < 8; ++i) {
            const assignment primary{i, 17};
            assignment auxiliary;
            builder witness(primary, auxiliary);
            BOOST_REQUIRE(circuit(witness) == output);
            BOOST_CHECK(cs.is_satisfied(primary, auxiliary) == (i < table.size()));
            if (i < table.size()) {
                BOOST_CHECK(witness.value(output[i % 2 == 0]) == table[i]);
                BOOST_CHECK(witness.value(output[i % 2 == 1]) == value {17});
                check_tampering(cs, primary, auxiliary);
            }
        }
    }

    BOOST_AUTO_TEST_CASE(lookup_copies_constants_before_growing_the_assignment) {
        const assignment primary{1, 0};
        assignment auxiliary{11, 17, 23};
        builder witness(primary, auxiliary);
        r1cs::arithmetic op(witness);
        const auto index = input_bits(witness, 1, 2);
        const auto first = op.lookup({}, std::span<const value>(auxiliary).first(1));
        BOOST_CHECK(witness.evaluate(first) == value {11});
        const auto selected = op.lookup(index, auxiliary);
        BOOST_CHECK(witness.evaluate(selected) == value {17});
    }

    BOOST_AUTO_TEST_CASE(rejects_invalid_widths_bounds_wires_and_foreign_bits_before_emission) {
        system_type cs, other;
        cs.primary_input_size = 1;
        other.primary_input_size = 1;
        builder b(cs), elsewhere(other);
        r1cs::arithmetic op(b);
        const bit foreign = elsewhere.bit(1);
        const bits one{bit::constant(true)}, two{bit{}, bit{}}, bad{bit{}, foreign};
        const variable missing{2};
        const std::array<value, 3> table{1, 2, 3};
        BOOST_CHECK_THROW(op.pack_le({}), std::invalid_argument);
        BOOST_CHECK_THROW(op.pack_le(bits(32)), std::invalid_argument);
        BOOST_CHECK_THROW(op.unpack_le(variable {1}, 0), std::invalid_argument);
        BOOST_CHECK_THROW(op.unpack_le(variable {1}, 32), std::invalid_argument);
        BOOST_CHECK_THROW(op.unpack_le(missing, 2), std::invalid_argument);
        BOOST_CHECK_THROW(op.add(one, two), std::invalid_argument);
        BOOST_CHECK_THROW(op.subtract(one, one, foreign), std::invalid_argument);
        BOOST_CHECK_THROW(op.multiply({}, {}), std::invalid_argument);
        BOOST_CHECK_THROW(op.less_than(one, -1), std::invalid_argument);
        BOOST_CHECK_THROW(op.assert_less_equal(one, -1), std::invalid_argument);
        BOOST_CHECK_THROW(op.pack_le(bad), std::invalid_argument);
        BOOST_CHECK_THROW(op.less_equal(two, bad), std::invalid_argument);
        BOOST_CHECK_THROW(op.conditional_swap(foreign, variable {1}, variable {1}), std::invalid_argument);
        BOOST_CHECK_THROW(op.conditional_swap({}, variable {1}, missing), std::invalid_argument);
        BOOST_CHECK_THROW(op.lookup(one, table), std::invalid_argument);
        BOOST_CHECK_THROW(op.lookup(two, {}), std::invalid_argument);
        BOOST_CHECK_THROW(op.lookup(bad, table), std::invalid_argument);
        BOOST_CHECK_EQUAL(cs.num_constraints(), 0U);
        BOOST_CHECK_EQUAL(cs.auxiliary_input_size, 0U);
    }

BOOST_AUTO_TEST_SUITE_END()
