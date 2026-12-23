//---------------------------------------------------------------------------//
// Copyright (c) 2025 Alexander Vasilyev <mizabrik@nil.foundation>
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

#pragma once

#include <algorithm>
#include <array>
#include <optional>
#include <span>

#include <nil/blueprint/zkevm_bbf/types/zkevm_word.hpp>
#include <nil/crypto3/algebra/curves/alt_bn128.hpp>

namespace nil::blueprint::bbf::detail {
    template<size_t Bits>
    using big_uint = boost::multiprecision::number<boost::multiprecision::cpp_int_modular_backend<Bits>>;

    // EVM point and scalar arguments are virtually right-padded with zero bytes.

    template<size_t N>
    std::array<uint8_t, N> read_bytes(std::span<const uint8_t> &input) {
        std::array<uint8_t, N> result {};

        size_t n_read = std::min(N, input.size());
        std::copy_n(input.begin(), n_read, result.begin());
        input = input.subspan(n_read);
        return result;
    }

    template<size_t Bits>
    big_uint<Bits> read_big_uint(std::span<const uint8_t> &input) {
        big_uint<Bits> result;
        auto bytes = read_bytes<(Bits + 7) / 8>(input);
        import_bits(result, bytes.begin(), bytes.end());
        return result;
    }

    inline zkevm_word_type read_zkevm_word(std::span<const uint8_t> &input) {
        return read_big_uint<256>(input);
    }

    inline std::optional<crypto3::algebra::curves::alt_bn128_254::g1_type<>::value_type>
        read_alt_bn128_g1_point(std::span<const uint8_t> &input) {
        using Curve = crypto3::algebra::curves::alt_bn128_254;
        using Field = Curve::base_field_type;
        using Point = Curve::g1_type<>::value_type;

        std::array<Field::value_type, 2> coordinates;
        for (auto &c : coordinates) {
            auto value = read_zkevm_word(input);
            if (value >= Curve::base_field_type::modulus)
                return std::nullopt;
            c = Field::value_type(value);
        }

        if (coordinates[0].is_zero() && coordinates[1].is_zero())
            return Point::zero();

        Point point(coordinates[0], coordinates[1]);
        if (!point.is_well_formed())
            return std::nullopt;

        return point;
    }

    inline std::optional<crypto3::algebra::curves::alt_bn128_254::g2_type<>::value_type>
        read_alt_bn128_g2_point(std::span<const uint8_t> &input) {
        using Curve = crypto3::algebra::curves::alt_bn128_254;
        using BaseField = Curve::base_field_type;
        using Field = Curve::g2_type<>::field_type;
        using Point = Curve::g2_type<>::value_type;
        using crypto3::algebra::curves::detail::subgroup_check;

        std::array<Field::value_type, 2> coordinates;
        for (auto &c : coordinates) {
            auto a = read_zkevm_word(input);
            auto b = read_zkevm_word(input);

            if (a >= BaseField::modulus || b >= BaseField::modulus)
                return std::nullopt;
            c = Field::value_type(b, a);
        }

        if (coordinates[0].is_zero() && coordinates[1].is_zero())
            return Point::zero();

        Point p(coordinates[0], coordinates[1]);
        if (!p.is_well_formed() || !subgroup_check(p))
            return std::nullopt;
        return p;
    }

}    // namespace nil::blueprint::bbf::detail
