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

#define BOOST_TEST_MODULE pubkey_mlkem768_keygen_test

#include <nil/crypto3/pubkey/mlkem768/keygen.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <numeric>
#include <span>
#include <string>
#include <type_traits>
#include <utility>

#include <boost/test/unit_test.hpp>

#include <nil/crypto3/hash/algorithm/hash.hpp>
#include <nil/crypto3/hash/sha2.hpp>
#include <nil/crypto3/hash/sha3.hpp>

namespace {
    using nil::crypto3::pubkey::mlkem768::keypair;
    using seed_type = std::array<std::uint8_t, 64>;

    template<typename T>
    concept CanBorrowTemporary = requires(T &&owner) { std::move(owner).decapsulation_key(); };

    static_assert(!std::is_copy_constructible_v<keypair> && !std::is_copy_assignable_v<keypair>);
    static_assert(!std::is_move_constructible_v<keypair> && !std::is_move_assignable_v<keypair>);
    static_assert(!CanBorrowTemporary<keypair> && !CanBorrowTemporary<const keypair>);
    static_assert(!std::is_constructible_v<keypair, std::array<std::uint8_t, 63>>);
    static_assert(!std::is_constructible_v<keypair, std::array<std::uint8_t, 65>>);

    std::string sha256(std::span<const std::uint8_t> input) {
        return nil::crypto3::hash<nil::crypto3::hashes::sha2<256>>(input.begin(), input.end());
    }
} // namespace

BOOST_AUTO_TEST_CASE(wallet_seed_expands_once_and_owns_the_key) {
    seed_type seed;
    std::iota(seed.begin(), seed.end(), 0);
    const auto original = seed;
    const keypair keys(seed);
    BOOST_CHECK(seed == original);
    const auto dk = keys.decapsulation_key();
    seed.fill(0);
    const auto ek = keys.encapsulation_key();

    // shielded-bitcoin, mlkem768_seed_vector_and_roundtrip, d || z = 00..3f.
    BOOST_CHECK_EQUAL(sha256(ek), "0b7934c83125c788995e2ba6bd761e33046b3e40571be53e023309a29f398cc9");
    BOOST_CHECK(ek == keypair(original).encapsulation_key());
    BOOST_CHECK(dk.data() == keys.decapsulation_key().data());
    BOOST_REQUIRE_EQUAL(dk.size(), 2400);
    BOOST_REQUIRE_EQUAL(ek.size(), 1184);
    BOOST_CHECK(std::ranges::equal(dk.subspan<1152, 1184>(), ek));
    const nil::crypto3::hashes::sha3<256>::digest_type h = nil::crypto3::hash<nil::crypto3::hashes::sha3<256>>(ek);
    BOOST_CHECK(std::ranges::equal(dk.subspan<2336, 32>(), h));
    BOOST_CHECK(std::ranges::equal(dk.last<32>(), std::span {original}.last<32>()));
}

BOOST_AUTO_TEST_CASE(changing_z_only_changes_the_implicit_rejection_value) {
    seed_type seed{};
    const keypair first(seed);
    std::fill(seed.begin() + 32, seed.end(), 0xff);
    const keypair second(seed);

    BOOST_CHECK(first.encapsulation_key() == second.encapsulation_key());
    const auto a = first.decapsulation_key();
    const auto b = second.decapsulation_key();
    BOOST_CHECK(std::ranges::equal(a.first<2368>(), b.first<2368>()));
    BOOST_CHECK(std::ranges::all_of(a.last<32>(), [](auto byte) { return byte == 0; }));
    BOOST_CHECK(std::ranges::equal(b.last<32>(), std::span {seed}.last<32>()));
}

BOOST_AUTO_TEST_CASE(nist_acvp_keygen_vectors) {
    // NIST ACVP-Server c719d09ba78c58c8a2083f0967c23fafb2e088bc, ML-KEM-keyGen-FIPS203,
    // group 2, cases 26 and 50. Hash the complete ek and dk byte strings with SHA-256.
    const auto check = [](const seed_type &seed, const char *ek_digest, const char *dk_digest) {
        const keypair keys(seed);
        BOOST_CHECK_EQUAL(sha256(keys.encapsulation_key()), ek_digest);
        BOOST_CHECK_EQUAL(sha256(keys.decapsulation_key()), dk_digest);
    };

    check({
              0x66, 0x2f, 0x99, 0x1d, 0x44, 0xc8, 0x4d, 0x25, 0x80, 0xdd, 0x89, 0x39, 0x39, 0x68, 0xec, 0x2d,
              0xdd, 0x33, 0xb9, 0x05, 0x19, 0x5c, 0x35, 0x96, 0xec, 0x52, 0x93, 0xcd, 0x71, 0x4f, 0x78, 0xcb,
              0xc8, 0x43, 0xf5, 0x58, 0x3d, 0x31, 0xb7, 0x59, 0x3c, 0x28, 0x85, 0x9d, 0xa3, 0xa1, 0x27, 0x76,
              0x4d, 0x12, 0x43, 0x52, 0xb6, 0xa7, 0xcc, 0x5b, 0x87, 0xd7, 0x4f, 0xfc, 0x22, 0x89, 0x4e, 0x05
          },
          "1d36fae0368a910719b0a7f18524d0c4d4bad9f531a6b83d1b61ad2c37e1b165",
          "c9080ab64d442e821563837d4212f611ee0f7cdeca271e7f9623a4c7dd2c5a6a");
    check({
              0xa9, 0x72, 0x82, 0x94, 0x90, 0xa4, 0xed, 0x8c, 0xa2, 0x65, 0x75, 0x3c, 0xd2, 0xb3, 0xce, 0x1a,
              0xcf, 0xcf, 0x42, 0x84, 0x50, 0x52, 0xa3, 0xca, 0xaf, 0xee, 0xe8, 0xce, 0x86, 0x16, 0x85, 0x26,
              0xc6, 0x39, 0x84, 0xda, 0x39, 0x1e, 0x36, 0x93, 0xb1, 0xe6, 0x64, 0xa6, 0x04, 0x95, 0x3c, 0xc6,
              0x00, 0xbb, 0xb5, 0x00, 0xe2, 0x2b, 0x5b, 0x2d, 0x4c, 0xbb, 0xb3, 0xc6, 0x38, 0x9f, 0x73, 0x06
          },
          "9a93712fb94e4c9dbb6d7c2c6c2dfa8739cc2e7fedec070f024b8203f80d8bed",
          "23885bacb2d95fec9a86455b041e020db4af9e7516786fee86a9c0c6267cb8fe");
}
