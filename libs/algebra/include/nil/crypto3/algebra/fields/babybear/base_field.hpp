//---------------------------------------------------------------------------//
// Copyright (c) 2024 Alexey Kokoshnikov <alexeikokoshnikov@nil.foundation>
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

#ifndef CRYPTO3_ALGEBRA_FIELDS_BABYBEAR_BASE_FIELD_HPP
#define CRYPTO3_ALGEBRA_FIELDS_BABYBEAR_BASE_FIELD_HPP

#include <string_view>

#include <nil/crypto3/algebra/fields/detail/element/fp.hpp>

#include <nil/crypto3/algebra/fields/params.hpp>
#include <nil/crypto3/algebra/fields/field.hpp>
#include <nil/crypto3/algebra/fields/fpn.hpp>

namespace nil {
    namespace crypto3 {
        namespace algebra {
            namespace fields {
                class babybear_base_field : public field<32> {
                public:
                    typedef field<32> policy_type;

                    using small_subfield = babybear_base_field;

                    constexpr static const std::size_t modulus_bits = policy_type::modulus_bits;
                    constexpr static const std::size_t number_bits = policy_type::number_bits;
                    constexpr static const std::size_t value_bits = modulus_bits;
                    constexpr static const std::size_t arity = 1;

                    typedef typename policy_type::integral_type integral_type;
                    typedef typename policy_type::extended_integral_type extended_integral_type;
#ifdef __ZKLLVM__
                    typedef __zkllvm_field_babybear_base value_type;
#else
                    // 15 * (1 << 27) + 1
                    constexpr static const integral_type modulus = 0x78000001_cppui_modular32;
                    constexpr static const integral_type group_order_minus_one_half = (modulus - 1u) / 2;

                    typedef typename policy_type::modular_backend modular_backend;
                    constexpr static const modular_params_type modulus_params = modulus.backend();
                    typedef boost::multiprecision::number<boost::multiprecision::backends::modular_adaptor<
                        modular_backend,
                        boost::multiprecision::backends::modular_params_ct<modular_backend, modulus_params>>>
                        modular_type;

                    typedef typename detail::element_fp<params<babybear_base_field>> value_type;
#endif
                };

                constexpr typename std::size_t const babybear_base_field::modulus_bits;
                constexpr typename std::size_t const babybear_base_field::number_bits;
                constexpr typename std::size_t const babybear_base_field::value_bits;

#ifdef __ZKLLVM__
#else
                constexpr typename babybear_base_field::integral_type const babybear_base_field::modulus;
                constexpr
                    typename babybear_base_field::integral_type const babybear_base_field::group_order_minus_one_half;
                constexpr typename babybear_base_field::modular_params_type const babybear_base_field::modulus_params;
#endif
                using babybear_fq = babybear_base_field;

                using babybear = babybear_base_field;

                namespace detail {
                    template<typename FieldType>
                    struct babybear_fp4_binomial_extension_params {
                        constexpr static std::size_t dimension = 4;
                        using field_type = FieldType;
                        using base_field_type = babybear;
                        constexpr static base_field_type::value_type non_residue = 11;
                        constexpr static base_field_type::value_type dim_unity_root = 1728404513;
                    };
                }    // namespace detail

                struct babybear_fp4 : public fpn<detail::babybear_fp4_binomial_extension_params<babybear_fp4>> {
                    using small_subfield = babybear;
                };

                namespace detail {
                    template<typename FieldType>
                    struct babybear_fp8_binomial_extension_params {
                        static constexpr std::size_t dimension = 8;
                        using field_type = FieldType;
                        using base_field_type = babybear;
                        // X^8 - 11 is irreducible: 8 divides p-1 and 11 is a nonsquare.
                        static constexpr base_field_type::value_type non_residue = 11;
                        // X^p = X * 11^((p-1)/8).
                        static constexpr base_field_type::value_type dim_unity_root = 420899707;
                    };
                }    // namespace detail

                struct babybear_fp8 : public fpn<detail::babybear_fp8_binomial_extension_params<babybear_fp8>> {
                    using small_subfield = babybear;
                    static constexpr std::string_view fiat_shamir_coordinate_domain =
                        "crypto3/babybear-fp8/fiat-shamir/v1";
                    static constexpr std::string_view fri_final_polynomial_domain = "crypto3/babybear-fp8/fri-final/v1";
                    static constexpr std::string_view fri_query_domain = "crypto3/babybear-fp8/fri-query/v1";
                    static constexpr std::string_view lpc_openings_domain = "crypto3/babybear-fp8/lpc-openings/v1";
                };

            }    // namespace fields
        }    // namespace algebra
    }    // namespace crypto3
}    // namespace nil

#endif    // CRYPTO3_ALGEBRA_FIELDS_BABYBEAR_BASE_FIELD_HPP
