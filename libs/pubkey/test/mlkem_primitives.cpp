//---------------------------------------------------------------------------//
// Copyright (c) 2026 Alloc Init Labs Inc.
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

#define BOOST_TEST_MODULE pubkey_mlkem_primitives_test

#include <nil/crypto3/pubkey/detail/mlkem/codec.hpp>
#include <nil/crypto3/pubkey/detail/mlkem/sampling.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <numeric>
#include <stdexcept>
#include <string>

#include <boost/test/unit_test.hpp>

#include <nil/crypto3/hash/sha2.hpp>

using namespace nil::crypto3::pubkey::detail::mlkem;

namespace {
    // Python hashlib vectors below use SHA-256 of struct.pack("<256H", *coefficients).
    std::string polynomial_digest(const polynomial &f) {
        std::array<std::uint8_t, 2 * n> bytes;
        for (std::size_t i = 0; i < n; ++i) {
            bytes[2 * i] = static_cast<std::uint8_t>(f[i]);
            bytes[2 * i + 1] = static_cast<std::uint8_t>(f[i] >> 8);
        }
        return nil::crypto3::hash<nil::crypto3::hashes::sha2<256>>(bytes);
    }

    template<std::size_t d>
    void check_codec() {
        constexpr std::uint32_t scale = 1U << d;
        for (std::size_t start = 0; start < q; start += n) {
            polynomial original, decoded, expected;
            std::array<std::uint8_t, 32 * d> encoded, packed {};
            for (std::size_t i = 0; i < n; ++i) {
                const auto x = (start + i) % q;
                original[i] = x;
                const auto y = d == 12 ? x : ((x * scale + q / 2) / q) % scale;
                expected[i] = d == 12 ? y : (y * q + scale / 2) / scale;
                for (std::size_t j = 0; j < d; ++j) {
                    const auto bit = d * i + j;
                    packed[bit / 8] |= ((y >> j) & 1) << (bit % 8);
                }
            }
            encode<d>(original, encoded);
            BOOST_CHECK(encoded == packed);
            BOOST_REQUIRE(decode<d>(encoded, decoded));
            BOOST_CHECK(decoded == expected);
        }
    }
}    // namespace

BOOST_AUTO_TEST_CASE(reduction_bounds) {
    bool exact = true;
    for (std::uint32_t x = 0; x < std::uint32_t {q} * q; ++x) {
        exact &= quotient_q(x) == x / q;
    }
    BOOST_CHECK(exact);
    for (std::uint32_t x = 0; x < 2 * q; ++x) {
        BOOST_REQUIRE_EQUAL(reduce_once(x), x % q);
    }
}

BOOST_AUTO_TEST_CASE(ntt_matches_ordered_quadratic_residues_and_negacyclic_product) {
    polynomial a, b;
    for (std::size_t i = 0; i < n; ++i) {
        a[i] = (37 * i * i + 506 * i + q - 1) % q;
        b[i] = (29 * i + q - 1) % q;
    }
    auto a_hat = a;
    auto b_hat = b;
    ntt(a_hat);
    ntt(b_hat);
    // Direct evaluation of even and odd coefficient sequences at 17^(2*BitRev7(i)+1).
    BOOST_CHECK_EQUAL(polynomial_digest(a_hat), "cd824ed09c52839b3e7f15d80119fcc743ca122592157ee19dbdb56cf6a8a52e");

    // Compare a + a*b against schoolbook multiplication modulo X^256 + 1.
    std::array<std::int64_t, n> product {};
    for (std::size_t i = 0; i < n; ++i) {
        for (std::size_t j = 0; j < n; ++j) {
            const auto term = std::int64_t {a[i]} * b[j];
            product[(i + j) % n] += i + j < n ? term : -term;
        }
    }
    polynomial expected;
    for (std::size_t i = 0; i < n; ++i) {
        expected[i] = ((a[i] + product[i]) % q + q) % q;
    }
    auto result = a_hat;
    multiply_add_ntts(result, a_hat, b_hat);
    inverse_ntt(result);
    BOOST_CHECK(result == expected);
    inverse_ntt(a_hat);
    BOOST_CHECK(a_hat == a);
    add(a_hat, b);
    for (std::size_t i = 0; i < n; ++i) {
        BOOST_CHECK_EQUAL(a_hat[i], (a[i] + b[i]) % q);
    }
}

BOOST_AUTO_TEST_CASE(encoding_and_compression_cover_every_residue) {
    check_codec<1>();
    check_codec<4>();
    check_codec<10>();
    check_codec<12>();
}

BOOST_AUTO_TEST_CASE(key_modulus_check_precedes_reduction) {
    std::array<std::uint8_t, 384> bytes {};
    polynomial f;
    bytes[1] = 0x0d;
    BOOST_REQUIRE(decode<12>(bytes, f));
    BOOST_CHECK_EQUAL(f[0], q - 1);
    bytes[0] = 1;
    BOOST_CHECK(!decode<12>(bytes, f));
    BOOST_CHECK_EQUAL(f[0], 0);

    bytes.fill(0);
    bytes[382] = 0xf0;
    bytes[383] = 0xff;
    BOOST_CHECK(!decode<12>(bytes, f));
    BOOST_CHECK_EQUAL(f.back(), 4095 - q);
}

BOOST_AUTO_TEST_CASE(sha3_key_and_expansion_vectors) {
    std::array<std::uint8_t, public_key_bytes> key;
    std::iota(key.begin(), key.end(), 0);
    nil::crypto3::static_digest<256> h;
    nil::crypto3::static_digest<512> g;
    hash_h(key, h);
    BOOST_CHECK_EQUAL(std::to_string(h), "055c55e4fa3ce64830aa290afbce33ffa2763b076a445608c27a5465b985317a");
    const auto d = public_key_view(key).first<32>();
    hash_g(d, k, g);
    BOOST_CHECK_EQUAL(std::to_string(g),
                      "5e43481c3eeb397eb192505229b67a201ea893c3e2cb32da8bc342fa4dea0578"
                      "3be652e1c62c09ccd08494aa24d118e221ce1dcdeaaa728c1013d9ee1ab37d5b");
    hash_g(d, public_key_view(key).subspan<32, 32>(), g);
    BOOST_CHECK_EQUAL(std::to_string(g),
                      "cb29601efbee71f4dfbb7f1c2bdaeafdb212df6ae35f8bb1ee6c0a245b99f3f3"
                      "5a82957567a30cfb01ae28b94c7223a62c5c786e8624b8faddcb913e3ab2ce71");
}

BOOST_AUTO_TEST_CASE(shake_matrix_and_noise_vectors) {
    std::array<std::uint8_t, seed_bytes> seed;
    std::iota(seed.begin(), seed.end(), 0);
    polynomial f;
    sample_noise(f, seed, 0);
    BOOST_CHECK_EQUAL(polynomial_digest(f), "bb4cfb12e430626f675b7d6b4fd13598d476f7fbdc8d8185c381373e9f2c20b7");
    sample_noise(f, seed, 6);
    BOOST_CHECK_EQUAL(polynomial_digest(f), "1d915ad3f130d277ae78f7026988135facc09fe47213fde91dad30887f0e11da");

    sample_ntt(f, seed, 2, 1);
    BOOST_CHECK_EQUAL(polynomial_digest(f), "e440fe79871fff5eb13e8c9479736989639890f23e79a47e6d2b7b342bfc6cdf");
    // The 256th accepted coefficient is the first candidate in the fourth SHAKE128 block.
    seed.front() = 113;
    sample_ntt(f, seed, 1, 2);
    BOOST_CHECK_EQUAL(polynomial_digest(f), "facfc9f50ea66ea1efb1e5088980740635b5e332ecc0888331fd6f5b4c7622d1");
}

BOOST_AUTO_TEST_CASE(clears_owned_arrays_on_return_and_unwind) {
    polynomial_vector secret;
    auto fill = [&](bool fail) {
        wipe_on_exit clear_secret(secret);
        for (auto &f : secret) {
            f.fill(0xabcd);
        }
        if (fail) {
            throw std::runtime_error("test");
        }
    };
    fill(false);
    BOOST_CHECK(secret == polynomial_vector {});
    BOOST_CHECK_THROW(fill(true), std::runtime_error);
    BOOST_CHECK(secret == polynomial_vector {});
}
