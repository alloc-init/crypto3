// SPDX-License-Identifier: MIT
#define BOOST_TEST_MODULE bn336_test
#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/pairing/bn336.hpp>
#include <nil/crypto3/algebra/algorithms/pair.hpp>

using namespace nil::crypto3::algebra;
using curve = curves::bn336;
using fq = curve::base_field_type;
using fr = curve::scalar_field_type;
using fp2 = fields::fp2<fq>::value_type;
using fp6 = fields::fp6_3over2<fq>::value_type;
using gt = curve::gt_type::value_type;
using g1 = curve::g1_type<>::value_type;
using g2 = curve::g2_type<>::value_type;
using policy = pairing::detail::pairing_params<curve>;

BOOST_AUTO_TEST_CASE(prime_fields) {
    static_assert(fq::modulus_bits == 336 && fr::modulus_bits == 336);
    static_assert(boost::multiprecision::msb(fq::modulus) == 335);
    static_assert(boost::multiprecision::msb(fr::modulus) == 335);
    auto check = []<class F>() {
        using value = typename F::value_type;
        using params = fields::arithmetic_params<F>;
        const value x(F::modulus - 3);
        BOOST_CHECK(x.squared() == value(9));
        BOOST_CHECK(x * x.inversed() == value::one());
        BOOST_CHECK(x.squared().sqrt().squared() == x.squared());
        auto root = value(F::mul_generator).pow(params::t);
        BOOST_CHECK(root == value(params::root_of_unity));
        BOOST_CHECK(root.pow(1u << (params::s - 1)) == -value::one());
    };
    check.template operator()<fq>();
    check.template operator()<fr>();
}

BOOST_AUTO_TEST_CASE(praxis_domain) {
    static_assert(fields::arithmetic_params<fr>::s == 24);
    constexpr unsigned n = 4608;    // 2^9 * 3^2
    static_assert((fr::modulus - 1) % n == 0);
    const auto root = fr::value_type(fr::mul_generator).pow((fr::modulus - 1) / n);
    BOOST_CHECK(root.pow(n) == fr::value_type::one());
    BOOST_CHECK(root.pow(n / 2) != fr::value_type::one());
    BOOST_CHECK(root.pow(n / 3) != fr::value_type::one());
}

BOOST_AUTO_TEST_CASE(tower_arithmetic) {
    const fp2 xi(2, 1);
    BOOST_CHECK(xi.mul_xi() == xi.squared());
    BOOST_CHECK(xi.squared().sqrt().squared() == xi.squared());
    BOOST_CHECK(xi.pow((fq::modulus - 1) / 6) == fields::detail::bn336_tower::w_frobenius);
    const gt x(fp6(xi, fp2(3, 4), fp2(5, 6)), fp6(fp2(7, 8), fp2(9, 10), fp2(11, 12)));
    BOOST_CHECK(x * x.inversed() == gt::one());
    auto y = x;
    for (unsigned i = 1; i <= 12; ++i) {
        y = y.pow(fq::modulus);
        BOOST_CHECK(y == x.Frobenius_map(i));
    }
    BOOST_CHECK(y == x);
}

BOOST_AUTO_TEST_CASE(generators_and_subgroups) {
    auto check = [](const auto &p) {
        BOOST_REQUIRE(!p.is_zero());
        BOOST_REQUIRE(p.is_well_formed());
        BOOST_CHECK((p * fr::modulus).is_zero());
        BOOST_CHECK(p * (fr::modulus - 1) == -p);
    };
    check(g1::one());
    check(g2::one());
}

BOOST_AUTO_TEST_CASE(reduced_pairing) {
    const auto p = g1::one();
    const auto q = g2::one();
    const auto e = pair_reduced<curve>(p, q).value();
    BOOST_REQUIRE(e != gt::one());
    // Independent affine Miller loop over a flat degree-12 field, see data/bn336.gp.
    constexpr std::array<fq::integral_type, 12> expected {
        0x5a5988a5a4a6b34f056e9c4712e5b2d9acc80e7e36e68ac369941442ab6720008d372305f9e88d850673_cppui_modular336,
        0x9a0cb02180d33c4b933e8756ac7c63f5a55c3a5061bbdd7a73ede81bdae61e42232e3cc173dcc8277076_cppui_modular336,
        0xd5f142f2a74e17aece95ee4714eecb39cc139b52652f92bd1fb4d68500bbf6c75b51855802a47a3e964_cppui_modular336,
        0x5ca90f8a20afbb9d3ca3077b72ce2d3cc59047d32a1fabe889ebbc168ffa17614c81d422bc8ac095b93e_cppui_modular336,
        0x405b97060aaadd7390a1c11aa4f410c8d977b62af0c57cdc11b5d7b0ebca5605c0423ae044f39836b3b0_cppui_modular336,
        0x19b7f567081c04372a676a53d2b211e3b2467061a53286661daa911f4ff6cbf3ccd8a52afd589d8625dc_cppui_modular336,
        0x5d43c02ae4c05a4ae4272dfa4dd1963a34d8547b246419858bbd90ef0ba1e29a7b4face30c1cd1ae830d_cppui_modular336,
        0x12a9e249390e28d531ad44726fb0c5e6bc1a3151d10a7ad223426a288afd453833073d8a01f802366f9f_cppui_modular336,
        0x15aafe17b07fcb53f135a58bb480c488faa51a8a1e1cf1f899dab756374ac4d3f1e34482fad7a37911f1_cppui_modular336,
        0x4556b2761af174847b549685ebe4ef91d3daee0f77f29f591d3464729d98aff6c0e8e8f42ab88f574fdc_cppui_modular336,
        0x1a1a56e624129e3dddbb5fb891c432ba9e3e07ae44c6ca33606a7ffc1d133a56f69325b5a6a18f6fd21a_cppui_modular336,
        0x788fb7f4d1f32322d55abd1d6daf2c567c8edac074466dd57e14553aea7ffeb243c93ab6738282f5c8c8_cppui_modular336};
    std::size_t index = 0;
    for (const auto &a : e.data)
        for (const auto &b : a.data)
            for (const auto &c : b.data)
                BOOST_CHECK(c.to_integral() == expected.at(index++));
    BOOST_CHECK(e.pow(fr::modulus) == gt::one());
    BOOST_CHECK(pair_reduced<curve>(p * fr::value_type(3), q * fr::value_type(7)).value() == e.pow(21u));
    const auto a = precompute_g1<curve>(p);
    const auto b = precompute_g2<curve>(q);
    const auto f = pair<curve>(p, q);
    BOOST_CHECK(double_miller_loop<curve>(a, b, a, b) == f.squared());
    const auto u = policy::final_exponent_z;
    const fq::integral_type scale = 2 * u * (6 * u * u + 3 * u + 1);
    BOOST_CHECK(f.pow(policy::final_exponent).pow(scale) == e);
}
