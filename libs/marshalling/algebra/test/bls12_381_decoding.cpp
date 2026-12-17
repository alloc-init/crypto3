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

#define BOOST_TEST_MODULE crypto3_marshalling_bls12_381_decoding_test

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <vector>

#include <boost/algorithm/hex.hpp>
#include <boost/mpl/list.hpp>
#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/curves/bls12.hpp>
#include <nil/crypto3/marshalling/algebra/types/curve_element.hpp>
#include <nil/crypto3/marshalling/multiprecision/types/integral.hpp>
#include <nil/marshalling/field_type.hpp>
#include <nil/marshalling/status_type.hpp>

namespace {
    using curve = nil::crypto3::algebra::curves::bls12_381;
    using g1 = curve::g1_type<>;
    using g2 = curve::g2_type<>;
    using groups = boost::mpl::list<g1, g2>;
    using type_base = nil::marshalling::field_type<nil::marshalling::option::big_endian>;
    using status_type = nil::marshalling::status_type;
    namespace types = nil::crypto3::marshalling::types;

    template<typename Group>
    using codec = types::curve_element<type_base, Group>;

    template<typename Group>
    using finite_codec = types::finite_curve_element<type_base, Group>;

    static_assert(codec<g1>::length() == 48 && codec<g2>::length() == 96);

    template<typename Group>
    using encoding = std::array<std::uint8_t, codec<Group>::length()>;

    template<typename Group>
    encoding<Group> encode(const typename Group::value_type &point) {
        encoding<Group> bytes;
        bytes.fill(0xa5);
        auto *output = bytes.data();
        BOOST_REQUIRE(codec<Group>(point).write(output, bytes.size()) == status_type::success);
        BOOST_CHECK(output == bytes.data() + bytes.size());
        return bytes;
    }

    template<typename Codec, typename Bytes>
    void check_read(const Bytes &bytes, status_type expected_status,
                    const typename Codec::value_type &expected_point = Codec::value_type::one()) {
        Codec result(Codec::value_type::one());
        const auto *input = bytes.data();
        BOOST_CHECK(result.read(input, bytes.size()) == expected_status);
        BOOST_CHECK(input == bytes.data() + Codec::length());
        // Invalid encodings must leave the original point intact.
        BOOST_CHECK(result.value() == expected_point);
    }

    template<typename Group>
    void reject_both_signs(encoding<Group> bytes) {
        for (std::uint8_t flags : {0x80, 0xa0}) {
            bytes.front() = flags;
            check_read<codec<Group>>(bytes, status_type::invalid_msg_data);
        }
    }
}    // namespace

BOOST_AUTO_TEST_SUITE(bls12_381_decoding)

BOOST_AUTO_TEST_CASE_TEMPLATE(signed_generators, Group, groups) {
    const std::string hex =
        Group::field_type::arity == 1 ?
            "97F1D3A73197D7942695638C4FA9AC0FC3688C4F9774B905A14E3A3F171BAC586C55E83FF97A1AEFFB3AF00ADB22C6BB" :
            "93E02B6052719F607DACD3A088274F65596BD0D09920B61AB5DA61BBDC7F5049334CF11213945D57E5AC7D055D042B7E"
            "024AA2B2F08F0A91260805272DC51051C6E47AD4FA403B02B4510B647AE3D1770BAC0326A805BBEFD48056C8C121BDB8";
    encoding<Group> expected;
    BOOST_REQUIRE_EQUAL(hex.size(), 2 * expected.size());
    boost::algorithm::unhex(hex, expected.begin());

    const auto generator = Group::value_type::one();
    for (const auto &point : {generator, -generator}) {
        BOOST_CHECK(encode<Group>(point) == expected);
        check_read<codec<Group>>(expected, status_type::success, point);
        check_read<finite_codec<Group>>(expected, status_type::success, point);
        expected.front() ^= 0x20;
    }

    // One field must leave the following data for the next read.
    std::vector<std::uint8_t> sequence(expected.begin(), expected.end());
    sequence.push_back(0xa5);
    check_read<finite_codec<Group>>(sequence, status_type::success, generator);
}

BOOST_AUTO_TEST_CASE_TEMPLATE(flags_and_infinity, Group, groups) {
    auto bytes = encode<Group>(Group::value_type::one());
    for (std::uint8_t flags : {0x00, 0x20, 0x40, 0x60, 0xc0, 0xe0}) {
        bytes.front() = (bytes.front() & 0x1f) | flags;
        check_read<codec<Group>>(bytes, status_type::invalid_msg_data);
    }

    encoding<Group> infinity {};
    infinity.front() = 0xc0;
    BOOST_CHECK(encode<Group>(Group::value_type::zero()) == infinity);
    check_read<codec<Group>>(infinity, status_type::success, Group::value_type::zero());
    check_read<finite_codec<Group>>(infinity, status_type::invalid_msg_data);

    for (std::uint8_t flags : {0x40, 0x60, 0xe0}) {
        bytes = infinity;
        bytes.front() = flags;
        check_read<codec<Group>>(bytes, status_type::invalid_msg_data);
    }
    for (std::size_t i = 0; i < infinity.size(); ++i) {
        BOOST_TEST_CONTEXT("nonzero infinity byte " << i) {
            bytes = infinity;
            bytes[i] |= 1;
            check_read<codec<Group>>(bytes, status_type::invalid_msg_data);
        }
    }
}

BOOST_AUTO_TEST_CASE_TEMPLATE(noncanonical_field_components, Group, groups) {
    using field_type = curve::base_field_type;
    using integral_type = field_type::integral_type;
    using component = types::integral<type_base, integral_type>;
    constexpr std::size_t arity = Group::field_type::arity;
    // These multiples have small enough X components that p + X fits in 381 bits.
    const auto point = Group::value_type::one() * (arity == 1 ? 2u : 5u);
    const auto canonical = encode<Group>(point);
    check_read<codec<Group>>(canonical, status_type::success, point);
    const auto x = point.to_affine().X;
    for (std::size_t i = 0; i < arity; ++i) {
        BOOST_TEST_CONTEXT("wire component " << i) {
            const auto coordinate = x.coordinate(arity - 1 - i).to_integral();
            BOOST_REQUIRE(coordinate <= std::numeric_limits<integral_type>::max() - field_type::modulus);
            for (const auto &raw : {field_type::modulus, integral_type(field_type::modulus + 1),
                                    integral_type(field_type::modulus + coordinate)}) {
                auto bytes = canonical;
                auto *output = bytes.data() + i * component::length();
                BOOST_REQUIRE(component(raw).write(output, component::length()) == status_type::success);
                bytes.front() |= canonical.front() & 0xe0;
                check_read<codec<Group>>(bytes, status_type::invalid_msg_data);
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(g2_second_component_has_no_flags) {
    for (const auto &point : {g2::value_type::zero(), g2::value_type::one()}) {
        for (std::uint8_t bit : {0x20, 0x40, 0x80}) {
            auto bytes = encode<g2>(point);
            bytes[48] |= bit;
            check_read<codec<g2>>(bytes, status_type::invalid_msg_data);
        }
    }
}

BOOST_AUTO_TEST_CASE(nonsquare_curve_equations) {
    encoding<g1> x1 {};
    x1.back() = 1;
    reject_both_signs<g1>(x1);
    encoding<g2> x2 {};
    reject_both_signs<g2>(x2);
    x2[47] = 2;
    reject_both_signs<g2>(x2);    // X = 2i
}

BOOST_AUTO_TEST_CASE(points_outside_prime_order_subgroups) {
    reject_both_signs<g1>({});    // (0, ±2) has order three.
    encoding<g2> x {};
    x.back() = 2;
    reject_both_signs<g2>(x);
    x.back() = 0;
    x[47] = 1;
    reject_both_signs<g2>(x);    // X = i
    x[47] = 2;
    x.back() = 1;
    reject_both_signs<g2>(x);    // X = 1 + 2i
}

BOOST_AUTO_TEST_CASE_TEMPLATE(truncated_input, Group, groups) {
    for (std::size_t size = 0; size < codec<Group>::length(); ++size) {
        const std::vector<std::uint8_t> bytes(size, 0xa5);
        auto input = bytes.begin();
        codec<Group> result(Group::value_type::one());
        BOOST_CHECK(result.read(input, size) == status_type::not_enough_data);
        BOOST_CHECK(input == bytes.begin());
        BOOST_CHECK(result.value() == Group::value_type::one());
    }
}

BOOST_AUTO_TEST_SUITE_END()
