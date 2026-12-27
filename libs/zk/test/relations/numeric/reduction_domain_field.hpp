#ifndef CRYPTO3_ZK_TEST_REDUCTION_DOMAIN_FIELD_HPP
#define CRYPTO3_ZK_TEST_REDUCTION_DOMAIN_FIELD_HPP

#include <nil/crypto3/algebra/fields/arithmetic_params/mnt4.hpp>

namespace nil::crypto3::algebra::fields {
    // Use MNT field arithmetic with a 64th root for the FFT. This exercises the
    // basic, step, and extended domains with at most 128 rows per reduction.
    struct reduction_domain_field : mnt4_base_field<298> {};

    template<>
    struct arithmetic_params<reduction_domain_field> : arithmetic_params<mnt4_base_field<298>> {
        using base_params = arithmetic_params<mnt4_base_field<298>>;
        static constexpr std::size_t s = 6;
        static constexpr auto root_of_unity = reduction_domain_field::value_type(base_params::root_of_unity)
                                                  .pow(std::size_t{1} << (base_params::s - s));
    };
}

#endif
