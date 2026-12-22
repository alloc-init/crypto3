//---------------------------------------------------------------------------//
// Copyright (c) 2026 Alloc Init Labs Inc.
// Copyright (c) 2026 [[alloc]init]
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

#define BOOST_TEST_MODULE r1cs_hkdf_sha256_test

#include <nil/blueprint/r1cs/components/kdf/hkdf_sha256.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <numeric>
#include <span>
#include <stdexcept>
#include <vector>

#include <boost/algorithm/hex.hpp>
#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/fields/bls12/scalar_field.hpp>

namespace {
    namespace r1cs = nil::blueprint::r1cs;
    using field_type = nil::crypto3::algebra::fields::bls12_scalar_field<381>;
    using builder_type = r1cs::circuit_builder<field_type>;
    using system_type = nil::crypto3::zk::snark::r1cs_constraint_system<field_type>;
    using sha256 = r1cs::components::sha256<field_type>;
    using r1cs::components::hkdf_sha256;
    using value_type = builder_type::value_type;
    using variable_type = builder_type::variable_type;
    using byte_type = builder_type::byte_type;
    using digest_type = sha256::digest_type;

    template<std::size_t Size>
    auto ascii(const char (&text)[Size]) {
        std::array<std::uint8_t, Size - 1> bytes;
        std::copy_n(text, bytes.size(), bytes.begin());
        return bytes;
    }

    std::array<std::uint8_t, 32> digest_bytes(const char (&hex)[65]) {
        std::array<std::uint8_t, 32> bytes;
        boost::algorithm::unhex(hex, hex + 64, bytes.begin());
        return bytes;
    }

    template<typename Builder>
    auto input(Builder &builder, std::span<const std::uint8_t> bytes) {
        std::vector<byte_type> result(bytes.size());
        for (std::size_t i = 0; i < bytes.size(); ++i) {
            for (std::size_t j = 0; j < 8; ++j) {
                result[i][j] = builder.allocate([&] { return value_type {(bytes[i] >> j) & 1}; });
            }
        }
        return result;
    }

    template<typename Builder>
    void bind(Builder &builder, const digest_type &digest, const char (&hex)[65]) {
        const auto bytes = digest_bytes(hex);
        for (std::size_t i = 0; i < digest.size(); ++i) {
            for (std::size_t j = 0; j < 8; ++j) {
                builder.assert_equal(digest[i][j], value_type {(bytes[i] >> j) & 1});
            }
        }
    }

    // Stream long transcripts while checking every row against an independently generated witness.
    struct row_checker {
        const std::vector<value_type> &auxiliary;
        std::size_t primary_input_size = 0;
        std::size_t auxiliary_input_size = 0;
        bool satisfied = true;

        void add_constraint(const builder_type::constraint_type &row) {
            satisfied = satisfied && row.is_satisfied({}, auxiliary);
        }
    };

    template<typename Transcript>
    void check(Transcript transcript) {
        std::vector<value_type> auxiliary;
        builder_type witness({}, auxiliary);
        const auto assigned = transcript(witness);
        row_checker circuit {auxiliary};
        r1cs::circuit_builder<field_type, row_checker> constraints(circuit);
        const auto result = transcript(constraints);
        BOOST_REQUIRE(assigned == result);
        BOOST_REQUIRE_EQUAL(circuit.auxiliary_input_size, auxiliary.size());
        BOOST_CHECK(circuit.satisfied);
    }

    void check_hkdf(std::span<const std::uint8_t> salt, std::span<const std::uint8_t> ikm,
                    std::span<const std::uint8_t> info, const char (&prk_hex)[65], const char (&okm_hex)[65]) {
        for (bool private_parameters : {false, true}) {
            check([&](auto &builder) {
                const auto key_material = input(builder, ikm);
                const auto salt_wires = private_parameters ? input(builder, salt) : std::vector<byte_type> {};
                const auto info_wires = private_parameters ? input(builder, info) : std::vector<byte_type> {};
                hkdf_sha256 kdf(builder);
                const auto prk = private_parameters ? kdf.extract(salt_wires, key_material) :
                                                      kdf.extract_constant(salt, key_material);
                const auto okm = private_parameters ? kdf.expand_wires(prk, info_wires) : kdf.expand(prk, info);
                bind(builder, prk, prk_hex);
                bind(builder, okm, okm_hex);
                return std::array {prk, okm};
            });
        }
    }
}    // namespace

BOOST_AUTO_TEST_SUITE(r1cs_hkdf_sha256_test_suite)

BOOST_AUTO_TEST_CASE(rfc5869_first_block) {
    // Appendix A.1 to A.3, checking both ways of supplying salt and info.
    std::array<std::uint8_t, 22> ikm;
    ikm.fill(0x0b);
    std::array<std::uint8_t, 13> salt;
    std::iota(salt.begin(), salt.end(), 0);
    std::array<std::uint8_t, 10> info;
    std::iota(info.begin(), info.end(), 0xf0);
    check_hkdf(salt, ikm, info, "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
               "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf");

    std::array<std::uint8_t, 80> long_ikm, long_salt, long_info;
    std::iota(long_ikm.begin(), long_ikm.end(), 0);
    std::iota(long_salt.begin(), long_salt.end(), 0x60);
    std::iota(long_info.begin(), long_info.end(), 0xb0);
    check_hkdf(long_salt, long_ikm, long_info, "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
               "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c");
    check_hkdf({}, ikm, {}, "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
               "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d");
}

BOOST_AUTO_TEST_CASE(full_block_salt_and_binary_info) {
    // Python hmac.digest over empty IKM, a 64-byte salt and info containing an embedded zero.
    std::array<std::uint8_t, 64> salt;
    std::iota(salt.begin(), salt.end(), 0);
    const std::array<std::uint8_t, 3> info {0x80, 0x00, 0xff};
    check_hkdf(salt, {}, info, "3499f163f48604c0b15ac89e4e7c66f314fb3b203b8ac2f564828e62f6be9d9d",
               "3cfd2aeac5d1fbabd9627d52732d9de14c86e5d397c24c7e5dbd57bb614ad2a8");
}

BOOST_AUTO_TEST_CASE(recipient_key) {
    // Context, shared secret and first Expand block for output 0 in shielded_wallet_recovery.json.
    // Python hashlib and hmac give this key, which reproduces the fixture's ciphertext and tag.
    check([](auto &builder) {
        const auto context =
            input(builder, digest_bytes("27de3ceedfc744acd43ab92a6a6c8ec7f50a22d510c89f3f1c1319077ea4d284"));
        const auto shared =
            input(builder, digest_bytes("9d0c7ee2f4927936565db0c86893adb3b88ada29e9d1cf6f494fc534f58c37f1"));
        hkdf_sha256 kdf(builder);
        const auto prk = kdf.extract(context, shared);
        const auto key = kdf.expand(prk, ascii("recipient"));
        bind(builder, prk, "67abcbd45eadfac8b125b67ae3f92b174091a8068ad33b855f286dacac04794e");
        bind(builder, key, "6923fd915de6cb532e8d9cce812179ae9193c5355d8614a519984fec6636a767");
        return std::array {prk, key};
    });
}

BOOST_AUTO_TEST_CASE(nullifier_transcript) {
    // Compose the tagged hash, constant-salt Extract, first Expand block and private-key HMAC
    // from shielded_sha256_r1cs_tests.cpp with a single shared constant wire.
    check([](auto &builder) {
        const auto spend =
            input(builder, digest_bytes("71241b5346efd233301071279b6c0ed29c17f2a38e0266c4bbf59908a6a93796"));
        const auto seed =
            input(builder, digest_bytes("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"));
        const auto position = input(builder, std::array<std::uint8_t, 8> {8, 7, 6, 5, 4, 3, 2, 1});
        hkdf_sha256 kdf(builder);
        const auto tag = digest_bytes("2cb6ccf8802a6c9b32eb0031357848d2e38649a53ad570db8dc7f9ed38169653");
        std::array<std::uint8_t, 64> prefix;
        std::ranges::copy(tag, prefix.begin());
        std::ranges::copy(tag, prefix.begin() + tag.size());
        const auto rho = sha256::hash(builder, prefix, seed);
        const auto prk = kdf.extract_constant(ascii("sbtc/wallet"), spend);
        const auto key = kdf.expand(prk, ascii("nullifier"));

        std::vector<byte_type> message;
        for (auto byte : ascii("sbtc/nullifier")) {
            message.push_back(kdf.constant(byte));
        }
        message.insert(message.end(), rho.begin(), rho.end());
        message.insert(message.end(), position.begin(), position.end());
        const auto tag_wires = kdf.hmac(key, message);
        bind(builder, tag_wires, "403f701ca46134ffcbea1ae40e0e0b1b160ec9766d1cdc14bbd3b85c98b2ad13");
        return std::array {rho, prk, key, tag_wires};
    });
}

BOOST_AUTO_TEST_CASE(rfc4231_private_key_and_tampering) {
    std::array<std::uint8_t, 20> key_bytes;
    key_bytes.fill(0x0b);
    auto message_bytes = ascii("Hi There");
    const auto transcript = [&](builder_type &builder) {
        const auto key = input(builder, key_bytes);
        const auto message = input(builder, message_bytes);
        hkdf_sha256 kdf(builder);
        return kdf.hmac(key, message);
    };

    system_type system;
    builder_type constraints(system);
    const auto tag = transcript(constraints);
    BOOST_REQUIRE(system.is_valid());
    const auto first_zero = variable_type {(key_bytes.size() + message_bytes.size()) * 8 + 1};
    const variable_type one {0}, inverse {first_zero.index + 1};
    using row = builder_type::constraint_type;
    using linear = builder_type::combination_type;
    BOOST_CHECK(system.constraints.at(0) == (row {first_zero, one, value_type::zero()}));
    BOOST_CHECK(system.constraints.at(1) == (row {linear {variable_type {2}} + linear {inverse}, one, one}));
    // Each key byte supplies six complements shared between the pads.
    const auto inner_zero = variable_type {first_zero.index + 6 * key_bytes.size() + 1};
    BOOST_CHECK(system.constraints.at(1 + 6 * key_bytes.size()) == (row {inner_zero, one, value_type::zero()}));

    std::vector<value_type> auxiliary;
    const auto assign = [&] {
        auxiliary.clear();
        builder_type witness({}, auxiliary);
        BOOST_REQUIRE(transcript(witness) == tag);
        BOOST_REQUIRE_EQUAL(system.auxiliary_input_size, auxiliary.size());
    };
    assign();
    BOOST_REQUIRE(system.is_satisfied({}, auxiliary));
    for (auto wire : {first_zero, inverse, inner_zero, tag.front().front(), tag.back().back()}) {
        auto &bit = auxiliary.at(wire.index - 1);
        bit = value_type::one() - bit;
        BOOST_CHECK(!system.is_satisfied({}, auxiliary));
        bit = value_type::one() - bit;
    }
    bind(constraints, tag, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    BOOST_REQUIRE(system.is_satisfied({}, auxiliary));
    for (auto *byte : {&key_bytes.front(), &message_bytes.back()}) {
        *byte ^= 1;
        assign();
        BOOST_CHECK(!system.is_satisfied({}, auxiliary));
        *byte ^= 1;
    }
}

BOOST_AUTO_TEST_CASE(mixed_constant_key) {
    check([](auto &builder) {
        hkdf_sha256 kdf(builder);
        const std::array key {kdf.constant(0xff), kdf.constant(0), kdf.constant(0xff)};
        const auto result = kdf.hmac(key, {});
        bind(builder, result, "4f09e385eeeb12b7c4305ea083a8258cc0026e15c7922a6263d762ff6adb4abd");
        return result;
    });
}

BOOST_AUTO_TEST_CASE(rejects_invalid_inputs_before_appending_mac) {
    system_type system;
    system.auxiliary_input_size = 1;
    builder_type constraints(system);
    std::vector<value_type> auxiliary {1};
    builder_type witness({}, auxiliary);
    hkdf_sha256 circuit(constraints), assignment(witness);
    std::array<byte_type, 65> key {};
    key.front().front() = variable_type {1};
    std::array<byte_type, 1> message {};
    message.back().back() = variable_type {3};
    BOOST_CHECK_THROW(circuit.hmac(key, message), std::invalid_argument);
    BOOST_CHECK_THROW(assignment.hmac(key, message), std::invalid_argument);
    BOOST_CHECK_THROW(circuit.hmac(message, key), std::invalid_argument);
    BOOST_CHECK_THROW(assignment.hmac(message, key), std::invalid_argument);
    auxiliary.front() = value_type {2};
    BOOST_CHECK_THROW(assignment.hmac(key, {}), std::invalid_argument);
    BOOST_CHECK_THROW(assignment.hmac({}, key), std::invalid_argument);
    BOOST_CHECK_EQUAL(system.num_constraints(), 1);
    BOOST_CHECK_EQUAL(system.auxiliary_input_size, 2);
    BOOST_CHECK_EQUAL(auxiliary.size(), 2);
}

BOOST_AUTO_TEST_SUITE_END()
