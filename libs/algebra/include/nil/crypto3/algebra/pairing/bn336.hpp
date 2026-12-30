// SPDX-License-Identifier: MIT
#pragma once

#include <nil/crypto3/algebra/curves/bn336.hpp>
#include <nil/crypto3/algebra/pairing/alt_bn128.hpp>

namespace nil::crypto3::algebra::pairing {
    template<>
    class detail::pairing_params<curves::bn336> {
        using curve_type = curves::bn336;
        using g2_params = curve_type::g2_type<>::params_type;

    public:
        using integral_type = curve_type::base_field_type::integral_type;
        using extended_integral_type = curve_type::base_field_type::extended_integral_type;
        using g2_field_type = g2_params::field_type;
        static constexpr std::size_t integral_type_max_bits = curve_type::base_field_type::modulus_bits;
        static constexpr integral_type final_exponent_z = fields::detail::bn_prime_params<336>::u;
        static constexpr bool final_exponent_is_z_neg = false;
        static constexpr integral_type ate_loop_count = 6 * final_exponent_z + 2;
        static constexpr bool ate_is_loop_count_neg = false;
        static constexpr auto ate_loop_count_sbit = [] {
            std::array<std::int8_t, boost::multiprecision::msb(ate_loop_count) + 1> bits {};
            for (std::size_t i = 0; i < bits.size(); ++i)
                bits[i] = boost::multiprecision::bit_test(ate_loop_count, i);
            return bits;
        }();
        static constexpr extended_integral_type final_exponent = [] {
            extended_integral_type power = 1;
            for (unsigned i = 0; i < 12; ++i)
                power *= extended_integral_type(curve_type::base_field_type::modulus);
            return (power - 1) / extended_integral_type(curve_type::scalar_field_type::modulus);
        }();
        static constexpr auto twist = g2_params::twist;
        static constexpr auto twist_coeff_b = g2_params::b;
        static constexpr auto twist_type = curve_twist_type::TWIST_TYPE_D;
        static constexpr auto TWIST_MUL_BY_Q_X = fields::detail::bn336_tower::w_frobenius.squared();
        static constexpr auto TWIST_MUL_BY_Q_Y = TWIST_MUL_BY_Q_X * fields::detail::bn336_tower::w_frobenius;
    };

    template<>
    struct pairing_policy<curves::bn336> : bn_sbit_ate_policy<curves::bn336> { };
}    // namespace nil::crypto3::algebra::pairing
