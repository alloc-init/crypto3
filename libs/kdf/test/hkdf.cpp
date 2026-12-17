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

#define BOOST_TEST_MODULE hkdf_test

#include <nil/crypto3/hash/algorithm/hash.hpp>
#include <nil/crypto3/hash/sha2.hpp>
#include <nil/crypto3/kdf/algorithm/derive.hpp>
#include <nil/crypto3/kdf/hkdf.hpp>

#include <boost/algorithm/hex.hpp>
#include <boost/test/unit_test.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <limits>
#include <numeric>
#include <stdexcept>
#include <string>
#include <vector>

using namespace nil::crypto3;

namespace {
    typedef kdf::hkdf<hashes::sha2<256>> hkdf_sha256;
    typedef std::vector<std::uint8_t> bytes;

    bytes sequence(std::uint8_t first, std::size_t count) {
        bytes result(count);
        std::iota(result.begin(), result.end(), first);
        return result;
    }

    struct rfc5869_test_vector {
        bytes ikm;
        bytes salt;
        bytes info;
        const char *prk;
        const char *okm;
    };

    // RFC 5869 Appendix A.1 through A.3.
    const rfc5869_test_vector rfc5869_vectors[] = {
        {bytes(22, 0x0b), sequence(0x00, 13), sequence(0xf0, 10),
         "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
         "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
         "34007208d5b887185865"},
        {sequence(0x00, 80), sequence(0x60, 80), sequence(0xb0, 80),
         "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
         "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c"
         "59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71"
         "cc30c58179ec3e87c14c01d5c1f3434f1d87"},
        {bytes(22, 0x0b),
         {},
         {},
         "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
         "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"
         "9d201395faa4b61a96c8"},
    };
}    // namespace

BOOST_AUTO_TEST_SUITE(hkdf_test_suite)

BOOST_AUTO_TEST_CASE(hkdf_sha256_matches_rfc5869) {
    for (const auto &test_case : rfc5869_vectors) {
        const auto prk = hkdf_sha256::extract(test_case.salt, test_case.ikm);
        BOOST_TEST(std::to_string(prk) == test_case.prk);

        bytes expected;
        boost::algorithm::unhex(test_case.okm, std::back_inserter(expected));
        BOOST_TEST(hkdf_sha256::expand(prk, test_case.info, expected.size()) == expected);

        bytes result(expected.size());
        const auto end =
            derive<hkdf_sha256>(test_case.ikm, test_case.salt, test_case.info, expected.size(), result.begin());
        BOOST_CHECK(end == result.end());
        BOOST_TEST(result == expected);

        expected.resize(32);
        BOOST_TEST(derive<hkdf_sha256>(test_case.ikm, test_case.salt, test_case.info, 32) == expected);
    }
}

BOOST_AUTO_TEST_CASE(hkdf_sha256_iterator_api_writes_only_the_requested_prefix) {
    const auto &test_case = rfc5869_vectors[0];
    std::array<std::uint8_t, 2> result = {0, 0x7f};
    const auto end =
        derive<hkdf_sha256>(test_case.ikm.begin(), test_case.ikm.end(), test_case.salt.begin(), test_case.salt.end(),
                            test_case.info.begin(), test_case.info.end(), 1, result.begin());
    BOOST_CHECK(end == result.begin() + 1);
    BOOST_TEST(result[0] == 0x3c);
    BOOST_TEST(result[1] == 0x7f);
}

BOOST_AUTO_TEST_CASE(hkdf_sha256_accepts_binary_salt_and_info_at_maximum_length) {
    const bytes ikm = {0x00, 0x80, 0xff};
    const std::string salt("\xab\0\xff", 3);
    const std::string info("\xff\0\x80", 3);
    const bytes result = derive<hkdf_sha256>(ikm, salt, info, 255 * 32);
    BOOST_REQUIRE_EQUAL(result.size(), 255 * 32);

    // SHA-256 of all 255 output blocks, computed independently using Python's hmac and hashlib.
    const hashes::sha2<256>::digest_type digest = hash<hashes::sha2<256>>(result);
    BOOST_TEST(std::to_string(digest) == "d8ea9e3b3329f9e46b7db5f94920af751e5fb089dc015f48a977e4c7798802a2");
}

BOOST_AUTO_TEST_CASE(hkdf_sha256_zero_length_writes_nothing) {
    const bytes prk(32, 0x42);
    bytes result;
    hkdf_sha256::expand(prk, bytes {}, 0, std::back_inserter(result));
    BOOST_TEST(result.empty());
    BOOST_TEST(derive<hkdf_sha256>(bytes {}, bytes {}, bytes {}, 0).empty());
}

BOOST_AUTO_TEST_CASE(hkdf_sha256_rejects_invalid_lengths_before_writing) {
    const bytes prk(32, 0x42);
    bytes result;
    BOOST_CHECK_THROW(hkdf_sha256::expand(prk, bytes {}, 255 * 32 + 1, std::back_inserter(result)), std::length_error);
    BOOST_CHECK_THROW(hkdf_sha256::expand(prk, bytes {}, std::numeric_limits<std::size_t>::max()), std::length_error);
    BOOST_CHECK_THROW(hkdf_sha256::expand(bytes(31), bytes {}, 1, std::back_inserter(result)), std::invalid_argument);
    BOOST_TEST(result.empty());
}

BOOST_AUTO_TEST_SUITE_END()
