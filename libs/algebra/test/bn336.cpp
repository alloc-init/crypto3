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
        0x53d1a5832ca2179c881348e2c4527d0dff4a2a9f5fa06418694205b7d783a1ef568981cef1b612e81247_cppui_modular336,
        0x6f6ba25252540d79092a0285fb03752cf47b90fa08037a07d9ab1e938f4b84517e5eb48d3612e0bd4991_cppui_modular336,
        0x86aefe1b4d19f56f898fbe4f978d1881e34914879b712600e3fe210c90cbcdbf7528075cb89b73b0133e_cppui_modular336,
        0x4346dcf39ce5ddae6e93cbac50bef35827d9f665d73614b310cbe9d474a7a31e78ce8a8a491e84aca67d_cppui_modular336,
        0x9338b3eac85012a8889f52479a419267bf09892305a27bedb0fd8fbd9a52b960daf72e197a2751692827_cppui_modular336,
        0x7d9548f1dde652df344751496486344f6a2af04fee87d2a72fcc826ca85753d095443371cbfec08c727b_cppui_modular336,
        0xa30c73bd845c9f0e322d87bd2a3a94dc1515528f298d31eedd58903a8159058f517e561726171b972f03_cppui_modular336,
        0x7e47668fcb7b9b28f72c14cc27d82af0e90a0144e05109f170fb619c5d509b9b7fa9b2f5fc9eb3797354_cppui_modular336,
        0xa7e3bfc954b0aac790b3b740f6cc4e7f05a1ea4c16bab399f325c99fc5e339c230b3485acb00a9cfbf0c_cppui_modular336,
        0x7981282453193c122ad110ec2dabebd9345ef9bd50a0183ef11d3fca3354fab4587fb95811e5054fb5ff_cppui_modular336,
        0x80e2aaf2b9b78fb12026e69873d6c20e507459debfc3c8396c82fcc671039e3e69e9bb3f01496bb8e693_cppui_modular336,
        0x12c90f08d17cfcf71f3aca0b8181f8121238ac90357219c005899097cb461641402701af60a453714cf6_cppui_modular336};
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
