// SPDX-License-Identifier: MIT
#pragma once

#include <nil/crypto3/algebra/fields/alt_bn128/base_field.hpp>
#include <nil/crypto3/algebra/fields/alt_bn128/scalar_field.hpp>
#include <nil/crypto3/algebra/fields/fp12_2over3over2.hpp>

namespace nil::crypto3::algebra::fields {
    // Experimental BN instance. See libs/algebra/test/data/bn336.gp for derivation.
    template<>
    struct detail::bn_prime_params<336> {
        static constexpr auto u = 0x5c679fb9cc510c4e909f1_cppui_modular336;

        struct base : field<336> {
            static constexpr integral_type modulus =
                0x9c71cc7a168cee4b5a76614402364178fc7cd53b778863dba8eb6a44104fb6ccb0f2263542ae857cfd47_cppui_modular336;
            static constexpr integral_type mul_generator = 5;
        };
        struct scalar : field<336> {
            static constexpr integral_type modulus =
                0x9c71cc7a168cee4b5a76614402364178fc7cd53b76c043ff2c274c57cc63beb0e406bc8e4dc5bf000001_cppui_modular336;
            static constexpr integral_type mul_generator = 19;
        };
    };

    using bn336_base_field = alt_bn128_base_field<336>;
    using bn336_scalar_field = alt_bn128_scalar_field<336>;

    namespace detail {
        template<typename Field, std::size_t TwoAdicity>
        struct bn336_arithmetic : params<Field> {
            using integral_type = typename Field::integral_type;
            static constexpr std::size_t s = TwoAdicity;
            static constexpr integral_type t = (Field::modulus - 1) >> s;
            static constexpr integral_type t_minus_1_over_2 = (t - 1) >> 1;
            static constexpr integral_type arithmetic_generator = 1;
            static constexpr integral_type geometric_generator = 2;
            static constexpr integral_type multiplicative_generator = Field::mul_generator;
            static constexpr integral_type nqr = multiplicative_generator;
            static constexpr integral_type group_order = Field::group_order_minus_one_half;
        };
    }    // namespace detail

    template<>
    struct arithmetic_params<bn336_base_field> : detail::bn336_arithmetic<bn336_base_field, 1> {
        static constexpr integral_type root_of_unity = modulus - 1;
        static constexpr integral_type nqr_to_t = root_of_unity;
        static constexpr integral_type Rsquared =
            0x5437f558c9f3611e2bd522be5111f9d93087b527ae300860a9e1b82c4d3a3354ca439786d174f01feb82_cppui_modular336;
        static constexpr integral_type Rcubed =
            0x8947a9260921eb13b7d24faccd05f5d0dea44c6700109d5b7bc0a19fb252ee868e18819cbca67de3e1da_cppui_modular336;
    };

    template<>
    struct arithmetic_params<bn336_scalar_field> : detail::bn336_arithmetic<bn336_scalar_field, 24> {
        static constexpr integral_type root_of_unity =
            0x89c4353dc0138978d029c1008677aa25db338227d68ca263d7613c5cff68012a4f2ce5bb18289a576b06_cppui_modular336;
        static constexpr integral_type nqr_to_t = root_of_unity;
        static constexpr integral_type Rsquared =
            0x7b8801d947aa83ab99cfa6d8716ae725f704c80cbd83dbe94790201462e3dde52df2b12e090dccbc6479_cppui_modular336;
        static constexpr integral_type Rcubed =
            0x803ba8878e362d40b2f10b82ffe20644a296599fa56fe87711604971cc3a3d51fff705cbc457f739e21e_cppui_modular336;
    };

    template<>
    struct arithmetic_params<fp2<bn336_base_field>> : params<bn336_base_field> {
        static constexpr std::size_t s = 4;
        static constexpr extended_integral_type group_order = (extended_integral_type(modulus) * modulus - 1) >> 1;
        static constexpr extended_integral_type t = group_order >> (s - 1);
        static constexpr extended_integral_type t_minus_1_over_2 = (t - 1) >> 1;
        static constexpr std::array<integral_type, 2> nqr {2, 1};
        static constexpr std::array<integral_type, 2> nqr_to_t {
            0x8300db251c5911a54e34ed594976af8b06bfe3d177707c23f16c6c8e962314b236506374a6e8a7ad366e_cppui_modular336,
            0x5389d5237bf359f17263c86d7a9035b68c5a450d484d3660c51dfbb71c54eee8e8abd078385ed2d5a6e7_cppui_modular336};
    };

    namespace detail {
        template<>
        struct fp2_extension_params<bn336_base_field> : arithmetic_params<fp2<bn336_base_field>> {
            using field_type = fp2<bn336_base_field>;
            using underlying_field_type = bn336_base_field;
            using underlying_type = underlying_field_type::value_type;
            using non_residue_field_type = underlying_field_type;
            using non_residue_type = underlying_type;
            static constexpr std::array<integral_type, 2> xi {2, 1};
            static constexpr non_residue_type non_residue = non_residue_type(modulus - 1);
            static constexpr std::array<integral_type, 2> Frobenius_coeffs_c1 {1, modulus - 1};
            static constexpr extended_integral_type group_order_minus_one_half = group_order;
        };

        // i^2 = -1, v^3 = xi = 2+i, w^2 = v. Start from xi^((p-1)/6).
        struct bn336_tower : params<bn336_base_field> {
            using non_residue_field_type = fields::fp2<bn336_base_field>;
            using non_residue_type = non_residue_field_type::value_type;
            static constexpr auto xi = fp2_extension_params<bn336_base_field>::xi;
            static constexpr non_residue_type non_residue {xi[0], xi[1]};
            static constexpr non_residue_type w_frobenius {
                0x575228d0027784bd9c694adbd8467a128d1e06dbb1999f33807057976bba311f71aaea15d1b46c6e8d47_cppui_modular336,
                0x7016d5916066dac86e4127a11e4c77c04d71db0af67163e394dc31b66f7e30199e8f1ccb3f19cd8a085_cppui_modular336};

            // c_j = xi^(power * (p^j-1)/6); c_(j+1) = conjugate(c_j) * c_1.
            template<std::size_t N>
            static constexpr auto coefficients(const non_residue_type &step) {
                std::array<integral_type, 2 * N> result {};
                auto c = non_residue_type::one();
                for (std::size_t j = 0; j < N; ++j) {
                    result[2 * j] = c.data[0].to_integral();
                    result[2 * j + 1] = c.data[1].to_integral();
                    c = non_residue_type(c.data[0], -c.data[1]) * step;
                }
                return result;
            }
        };

        template<>
        struct fp6_3over2_extension_params<bn336_base_field> : bn336_tower {
            using field_type = fields::fp6_3over2<bn336_base_field>;
            using underlying_field_type = non_residue_field_type;
            using underlying_type = underlying_field_type::value_type;
            static constexpr auto Frobenius_coeffs_c1 = coefficients<6>(w_frobenius.squared());
            static constexpr auto Frobenius_coeffs_c2 = coefficients<6>(w_frobenius.squared().squared());
        };

        template<>
        struct fp12_2over3over2_extension_params<bn336_base_field> : bn336_tower {
            using field_type = fields::fp12_2over3over2<bn336_base_field>;
            using underlying_field_type = fields::fp6_3over2<bn336_base_field>;
            using underlying_type = underlying_field_type::value_type;
            static constexpr auto Frobenius_coeffs_c1 = coefficients<12>(w_frobenius);
        };
    }    // namespace detail
}    // namespace nil::crypto3::algebra::fields
