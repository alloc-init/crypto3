// SPDX-License-Identifier: MIT
#pragma once

#include <nil/crypto3/algebra/curves/detail/alt_bn128/254/short_weierstrass_params.hpp>

namespace nil::crypto3::algebra::curves::detail {
    template<typename Value>
    constexpr std::array<Value, 2> bn_zero_fill() {
#ifdef STANDARD_EC_INF_POINTS_ENABLED
        return {Value::zero(), Value::one()};
#else
        return {Value::zero(), Value::zero()};
#endif
    }

    template<std::size_t Version>
    struct alt_bn128_g1_params<Version, forms::short_weierstrass>
        : alt_bn128_params<Version, forms::short_weierstrass> {
        using curve_params = alt_bn128_params<Version, forms::short_weierstrass>;
        using field_type = typename alt_bn128_types<Version>::g1_field_type;

        template<typename Coordinates>
        using group_type = typename alt_bn128_types<Version>::template g1_type<forms::short_weierstrass, Coordinates>;

        static constexpr auto zero_fill = bn_zero_fill<typename field_type::value_type>();
        static constexpr auto one_fill = curve_params::g1_generator;
    };

    template<std::size_t Version>
    struct alt_bn128_g2_params<Version, forms::short_weierstrass>
        : alt_bn128_params<Version, forms::short_weierstrass> {
        using curve_params = alt_bn128_params<Version, forms::short_weierstrass>;
        using field_type = typename alt_bn128_types<Version>::g2_field_type;

        template<typename Coordinates>
        using group_type = typename alt_bn128_types<Version>::template g2_type<forms::short_weierstrass, Coordinates>;

        static constexpr typename field_type::value_type::underlying_type g1_b {curve_params::b};
        static constexpr auto b = curve_params::twist_b;
        static constexpr auto zero_fill = bn_zero_fill<typename field_type::value_type>();
        static constexpr auto one_fill = curve_params::g2_generator;
    };
}    // namespace nil::crypto3::algebra::curves::detail
