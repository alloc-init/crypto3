// SPDX-License-Identifier: MIT
#pragma once

#include <nil/crypto3/algebra/fields/bn336.hpp>
#include <nil/crypto3/algebra/curves/alt_bn128.hpp>
#include <nil/crypto3/algebra/curves/params/multiexp/alt_bn128.hpp>
#include <nil/crypto3/algebra/curves/params/wnaf/alt_bn128.hpp>

namespace nil::crypto3::algebra::curves {
    namespace detail {
        template<>
        struct alt_bn128_params<336, forms::short_weierstrass> {
            using base_field_type = fields::bn336_base_field;
            using scalar_field_type = fields::bn336_scalar_field;
            using fp = base_field_type::value_type;
            using fp2 = fields::fp2<base_field_type>::value_type;

            static constexpr base_field_type::integral_type a = 0;
            static constexpr base_field_type::integral_type b = 5;
            static constexpr fp2 twist = fields::detail::bn336_tower::non_residue;
            static constexpr fp2 twist_b = fp2(fp(2), -fp::one());    // 5/(2+i)
            static constexpr std::array<fp, 2> g1_generator = {
                fp(3),
                fp(0x481794b571cc581d0fea802f21e6f858b72cfbe9958735ef5a3c16084c8d61ccce2cee889e8e3cabb724_cppui_modular336)};
            static constexpr std::array<fp2, 2> g2_generator = {
                fp2(0x48e53dd36d0b75d8906f35190b49b16023a18647b653c12a61bff109ff4964dd1b188ebf587ca4db5d5e_cppui_modular336,
                    0x969dfebe27e7bdeb0de09a3fdc599c52da926fdd15b2fb81d31deb9481c1e37b76a9077ba3176b04b0aa_cppui_modular336),
                fp2(0x673b931014e7957ea931cb3cebca7d45e1c34c51f597e4c081be67303661b8ed747744f23a950c12457_cppui_modular336,
                    0x49f15ed406e928af7777560c69904167102c7e7a13939b1b34a04c1c8448b0a5e7badddf564845937e06_cppui_modular336)};
        };
    }    // namespace detail

    /// Experimental BN instance identified by u = 0x60000000000b8926909f1.
    using bn336 = alt_bn128<336>;

    // Window sizes are performance hints only. Reuse the BN254 thresholds
    // until there are separate measurements for six-limb points.
    template<>
    struct wnaf_params<bn336::g1_type<>> : wnaf_params<alt_bn128_254::g1_type<>> { };
    template<>
    struct wnaf_params<bn336::g2_type<>> : wnaf_params<alt_bn128_254::g2_type<>> { };
    template<>
    struct multiexp_params<bn336::g1_type<>> : multiexp_params<alt_bn128_254::g1_type<>> { };
    template<>
    struct multiexp_params<bn336::g2_type<>> : multiexp_params<alt_bn128_254::g2_type<>> { };
}    // namespace nil::crypto3::algebra::curves
