//---------------------------------------------------------------------------//
// Copyright (c) 2022 Mikhail Komarov <nemo@nil.foundation>
// Copyright (c) 2022 Nikita Kaskov <nbering@nil.foundation>
// Copyright (c) 2022 Ilias Khairullin <ilias@nil.foundation>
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

#define BOOST_TEST_MODULE crypto3_marshalling_eddsa_test

#include <vector>

#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/curves/ed25519.hpp>
#include <nil/crypto3/marshalling/pubkey/types/eddsa.hpp>

namespace types = nil::crypto3::marshalling::types;
namespace pubkey = nil::crypto3::pubkey;

template<typename Packed>
Packed round_trip(const Packed &key) {
    using nil::marshalling::status_type;
    std::vector<std::uint8_t> bytes(key.length());
    auto out = bytes.begin();
    BOOST_REQUIRE(key.write(out, bytes.size()) == status_type::success);
    BOOST_REQUIRE(out == bytes.end());

    Packed decoded;
    auto in = bytes.cbegin();
    BOOST_REQUIRE(decoded.read(in, bytes.size()) == status_type::success);
    BOOST_REQUIRE(in == bytes.cend());
    return decoded;
}

BOOST_AUTO_TEST_CASE(ed25519_key_round_trip) {
    using group_type = nil::crypto3::algebra::curves::ed25519::g1_type<>;
    using scheme_type = pubkey::eddsa<group_type, pubkey::eddsa_type::basic, void>;
    using private_key_type = pubkey::private_key<scheme_type>;
    using public_key_type = pubkey::public_key<scheme_type>;
    using endianness = nil::marshalling::option::little_endian;

    // The first Ed25519 test vector in RFC 8032.
    const private_key_type::private_key_type seed = {0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a,
                                                     0xf4, 0x92, 0xec, 0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32,
                                                     0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60};
    const public_key_type::schedule_type expected_public_key = {
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
        0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a};
    const private_key_type private_key(seed);
    const public_key_type public_key(expected_public_key);
    BOOST_REQUIRE(private_key.public_key_data() == expected_public_key);

    const auto packed_public = round_trip(types::fill_eddsa_public_key<public_key_type, endianness>(public_key));
    const auto decoded_public = types::make_eddsa_public_key<public_key_type, endianness>(packed_public);
    BOOST_CHECK(decoded_public.pubkey_point == public_key.pubkey_point);
    BOOST_CHECK(decoded_public.public_key_data() == expected_public_key);

    const auto packed_private = round_trip(types::fill_eddsa_private_key<private_key_type, endianness>(private_key));
    const auto decoded_private = types::make_eddsa_private_key<private_key_type, endianness>(packed_private);
    BOOST_CHECK(decoded_private.privkey == seed);
    BOOST_CHECK(decoded_private.h_privkey == private_key.h_privkey);
    BOOST_CHECK(decoded_private.s_reduced == private_key.s_reduced);
    BOOST_CHECK(decoded_private.public_key_data() == expected_public_key);
}
