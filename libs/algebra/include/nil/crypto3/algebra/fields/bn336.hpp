// SPDX-License-Identifier: MIT
#pragma once

#include <nil/crypto3/algebra/fields/alt_bn128/base_field.hpp>
#include <nil/crypto3/algebra/fields/alt_bn128/scalar_field.hpp>
#include <nil/crypto3/algebra/fields/fp12_2over3over2.hpp>

namespace nil::crypto3::algebra::fields {
    // Experimental BN instance. See libs/algebra/test/data/bn336.gp for derivation.
    template<>
    struct detail::bn_prime_params<336> {
        static constexpr auto u = 0x60000000000b8926909f1_cppui_modular336;

        struct base : field<336> {
            static constexpr integral_type modulus =
                0xb64000000057997cda380faa1acdd9f84c6e060216b11d31355263b357b28a1829ed8733a058e87cfd47_cppui_modular336;
            static constexpr integral_type mul_generator = 5;
        };
        struct scalar : field<336> {
            static constexpr integral_type modulus =
                0xb64000000057997cda380faa1acdd9f84c6e060215d91d3135522fca2a27be4d0b7cc6d60318a0000001_cppui_modular336;
            static constexpr integral_type mul_generator = 5;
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
            0x2b9757430626e5c5a679705cc137019f689b3733de2549c165e37718d12cea7eef84d154327aa0e8460b_cppui_modular336;
        static constexpr integral_type Rcubed =
            0x20fa447a358dda762ff407d23f9b364ebe93d3423e204da518286ef55e114fd57f55c744f5c9b3f8f5de_cppui_modular336;
    };

    template<>
    struct arithmetic_params<bn336_scalar_field> : detail::bn336_arithmetic<bn336_scalar_field, 29> {
        static constexpr integral_type root_of_unity =
            0xb1dff96f0475d65d736e5eafbcc9078fb1b8f92ea94fb95005205c0883a7dec818fdfffa31179cdd2c69_cppui_modular336;
        static constexpr integral_type nqr_to_t = root_of_unity;
        static constexpr integral_type Rsquared =
            0x33586c5144c406f2256867b3a9ed83105f9376b0abc2288138b30615a3f009922c03ba7a72fad0b212cc_cppui_modular336;
        static constexpr integral_type Rcubed =
            0x352fd68d11fa7485292f03673bd42d0b33258d84b829c81829eb3d2ff694bafee3ca7ceb40027b41ac95_cppui_modular336;
    };

    template<>
    struct arithmetic_params<fp2<bn336_base_field>> : params<bn336_base_field> {
        static constexpr std::size_t s = 4;
        static constexpr extended_integral_type group_order = (extended_integral_type(modulus) * modulus - 1) >> 1;
        static constexpr extended_integral_type t = group_order >> (s - 1);
        static constexpr extended_integral_type t_minus_1_over_2 = (t - 1) >> 1;
        static constexpr std::array<integral_type, 2> nqr {2, 1};
        static constexpr std::array<integral_type, 2> nqr_to_t {
            0xa064519bcbcb1fa012ca95c933947a6e40af7ac4aa02c7561c49e728c6ca8c2dd93ae44e4fd4cde77ae1_cppui_modular336,
            0x67e762f3c7b91d8f51fe875d82cea00cb9c6f10efae89075240424bba52bb88eae9b3702d7c69a3350f6_cppui_modular336};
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
                0xdc17faadf16fffdafd30f28e726f329fcd6aaffaaa999b4038ab06efd439b5abb7bd3ef44e9670bc25c_cppui_modular336,
                0x597c797b8f64f3861a0a5cc1b52dbfd08c97907f60b33f90ab22c8753020f66b9903c102ba8af8833371_cppui_modular336};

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
