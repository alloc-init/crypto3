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
                fp(0x16c6f380bbc4fca15d4c276367a0d37e8a4fd62fbb3460dda1a1ef925d16bf9cd4d3ce71b3c65b410217_cppui_modular336)};
            static constexpr std::array<fp2, 2> g2_generator = {
                fp2(0x26b0b04f94b32edfd316bdfae83f8a4ef6f2ff998a2dbdc8b5ee7ad658be1d40c6b4dad23f7f452eefd8_cppui_modular336,
                    0xe42b1a8ed7381521a8813b8c00d13ae344c4e3dcde60816a405386866d2625a9c5df59099ff3ffc70a5_cppui_modular336),
                fp2(0x85861977574bbc10f9b986ff886e5452ba0bb13ba554ac07684a2f5f499c1366da005b11e0aa54b912e8_cppui_modular336,
                    0x81c9f064542af816114a92e110d5d0466792e6c8fcb3711e0b9318caff1bd45faaafd5021418ff2d58ee_cppui_modular336)};
        };
    }    // namespace detail

    /// Experimental BN instance identified by u = 0x5c679fb9cc510c4e909f1.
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
