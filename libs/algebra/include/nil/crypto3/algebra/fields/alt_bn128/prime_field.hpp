// SPDX-License-Identifier: MIT
#pragma once

#include <nil/crypto3/algebra/fields/detail/element/fp.hpp>
#include <nil/crypto3/algebra/fields/field.hpp>
#include <nil/crypto3/algebra/fields/params.hpp>

namespace nil::crypto3::algebra::fields::detail {
    // The curve version identifies a parameter set, not the width of either prime.
    template<std::size_t Version>
    struct bn_prime_params;

    template<>
    struct bn_prime_params<254> {
        struct base : field<254> {
            static constexpr integral_type modulus =
                0x30644E72E131A029B85045B68181585D97816A916871CA8D3C208C16D87CFD47_cppui_modular254;
            static constexpr integral_type mul_generator = 3;
        };

        struct scalar : field<254> {
            static constexpr integral_type modulus =
                0x30644E72E131A029B85045B68181585D2833E84879B9709143E1F593F0000001_cppui_modular254;
            static constexpr integral_type mul_generator = 5;
        };
    };

    template<typename Derived, typename Prime>
    struct bn_prime_field : Prime {
        using policy_type = field<Prime::modulus_bits>;
        using small_subfield = Derived;
        using modular_backend = typename Prime::modular_backend;
        static constexpr typename Prime::integral_type group_order_minus_one_half = (Prime::modulus - 1) >> 1;
        static constexpr typename Prime::modular_params_type modulus_params = Prime::modulus.backend();
        using modular_type = boost::multiprecision::number<boost::multiprecision::backends::modular_adaptor<
            modular_backend, boost::multiprecision::backends::modular_params_ct<modular_backend, modulus_params>>>;
        using value_type = element_fp<params<Derived>>;
        static constexpr std::size_t value_bits = Prime::modulus_bits;
        static constexpr std::size_t arity = 1;
    };
}    // namespace nil::crypto3::algebra::fields::detail
