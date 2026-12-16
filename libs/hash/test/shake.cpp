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

#define BOOST_TEST_MODULE shake_test

#include <nil/crypto3/hash/shake.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <numeric>
#include <span>
#include <stdexcept>
#include <string>

#include <boost/property_tree/json_parser.hpp>
#include <boost/property_tree/ptree.hpp>
#include <boost/test/unit_test.hpp>

#include <nil/crypto3/hash/algorithm/hash.hpp>
#include <nil/crypto3/hash/keccak.hpp>
#include <nil/crypto3/hash/sha3.hpp>

using namespace nil::crypto3;

namespace {
    // Check both public interfaces against the same bytes. The hex vectors below were
    // generated with Python's hashlib.shake_128 and hashlib.shake_256 hexdigest(length).
    template<std::size_t SecurityBits, std::size_t OutputBytes>
    void check_vector(std::span<const std::uint8_t> input, const std::string &expected) {
        using hash_type = hashes::shake<SecurityBits, OutputBytes * 8>;
        std::string digest = hash<hash_type>(input.begin(), input.end());
        BOOST_CHECK_EQUAL(digest, expected);

        hashes::shake_xof<SecurityBits> xof;
        xof.absorb(input);
        typename hash_type::digest_type output;
        xof.squeeze(output);
        BOOST_CHECK_EQUAL(std::to_string(output), expected);
    }

    template<std::size_t SecurityBits>
    void check_streaming() {
        using xof_type = hashes::shake_xof<SecurityBits>;
        constexpr std::size_t rate = xof_type::rate_bytes;
        using hash_type = hashes::shake<SecurityBits, (2 * rate + 3) * 8>;
        std::array<std::uint8_t, 2 * rate + 7> input;
        std::iota(input.begin(), input.end(), 0);
        const typename hash_type::digest_type expected = hash<hash_type>(input);

        accumulator_set<hash_type> acc;
        hash<hash_type>(input.begin(), input.begin() + 5, acc);
        hash<hash_type>(input.begin() + 5, input.end(), acc);
        BOOST_CHECK_EQUAL(std::to_string(accumulators::extract::hash<hash_type>(acc)), std::to_string(expected));

        xof_type xof;
        const std::span<const std::uint8_t> message(input);
        xof.absorb(message.first(5));
        xof.squeeze({});
        xof.absorb(message.subspan(5, rate));
        xof.absorb(message.subspan(5 + rate));

        typename hash_type::digest_type output;
        std::span<std::uint8_t> bytes(output);
        xof.squeeze(bytes.first(rate - 1));
        BOOST_CHECK_THROW(xof.absorb(message), std::logic_error);
        xof.squeeze({});
        xof.squeeze(bytes.subspan(rate - 1, 2));
        xof.squeeze(bytes.subspan(rate + 1, rate - 1));
        xof.squeeze(bytes.subspan(2 * rate));
        BOOST_CHECK_EQUAL(std::to_string(output), std::to_string(expected));
    }
}    // namespace

BOOST_AUTO_TEST_CASE(range_hash) {
    boost::property_tree::ptree vectors;
    boost::property_tree::read_json(TEST_DATA, vectors);
    for (const auto &[message, expected] : vectors.get_child("data_128")) {
        std::string digest = hash<hashes::shake<128, 256>>(message);
        BOOST_CHECK_EQUAL(digest, expected.data());
    }
    for (const auto &[message, expected] : vectors.get_child("data_256")) {
        std::string digest = hash<hashes::shake<256, 256>>(message);
        BOOST_CHECK_EQUAL(digest, expected.data());
    }
}

BOOST_AUTO_TEST_CASE(sponge_vectors) {
    check_vector<128, 32>({}, "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26");
    check_vector<256, 32>({}, "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f");

    std::array<std::uint8_t, 200> message;
    message.fill(0xa3);
    check_vector<256, 32>(message, "cd8a920ed141aa0407a22d59288652e9d9f1a7ee0c1e7c1ca699424da84a904d");
    check_vector<256, 281>(message,
                           "cd8a920ed141aa0407a22d59288652e9d9f1a7ee0c1e7c1ca699424da84a904d2d700caae7396ece"
                           "96604440577da4f3aa22aeb8857f961c4cd8e06f0ae6610b1048a7f64e1074cd629e85ad7566048e"
                           "fc4fb500b486a3309a8f26724c0ed628001a1099422468de726f1061d99eb9e93604d5aa7467d4b1"
                           "bd6484582a384317d7f47d750b8f5499512bb85a226c4243556e696f6bd072c5aa2d9b69730244b5"
                           "6853d16970ad817e213e470618178001c9fb56c54fefa5fee67d2da524bb3b0b61ef0e9114a92cdb"
                           "b6cccb98615cfe76e3510dd88d1cc28ff99287512f24bfafa1a76877b6f37198e3a641c68a7c42d4"
                           "5fa7acc10dae5f3cefb7b735f12d4e589f7a456e78c0f5e4c4471fffa5e4fa0514ae974d8c264851"
                           "3b");

    const std::array<std::uint8_t, 3> abc {'a', 'b', 'c'};
    check_vector<128, 176>(abc,
                           "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc844c50af32acd3f2c"
                           "dd066568706f509bc1bdde58295dae3f891a9a0fca5783789a41f8611214ce612394df286a62d1a2"
                           "252aa94db9c538956c717dc2bed4f232a0294c857c730aa16067ac1062f1201fb0d377cfb9cde4c6"
                           "3599b27f3462bba4a0ed296c801f9ff7f57302bb3076ee145f97a32ae68e76ab66c48d51675bd49a"
                           "cc29082f5647584e6aa01b3f5af05780");
    std::string sha3 = hash<hashes::sha3<256>>(abc);
    BOOST_CHECK_EQUAL(sha3, "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
}

BOOST_AUTO_TEST_CASE(ml_kem_lengths) {
    // Matrix expansion takes the 32-byte seed followed by column and row indices.
    std::array<std::uint8_t, 34> matrix;
    std::iota(matrix.begin(), matrix.begin() + 32, 0);
    matrix[32] = 1;
    matrix[33] = 2;
    check_vector<128, 840>(matrix,
                           "02ae6624d5ce84cc5921c1fb933691fa170c0a22dc76343cccfdcb53c660234b329633510c998679"
                           "299fafc6c81ec1d1679fc9721137996d4a0110a60bb4b02d7ee405e4cadb8fb10a8ecedc6623f008"
                           "ace1f94d3977daf2728ea0bf463905394b1a96934bb2a561bf00fb507e3f7336292ad82299b8f4fd"
                           "c671207b00520b1a134c0552539bf856bcded0880b3f51be5995b595cf78480f0f041415cfdcf1e8"
                           "076c2dd03e50c2574d3f908c308be4dc4ba7e50b3c8295a282dd99065b7a29c7448c24cea2d9e784"
                           "f1b5d678497da428393b1a96d5ea835b304a02c3197020e7a3a3b449e927c3b5bd16571697fbf373"
                           "47f05a347c96afa21666c628ae84d4e2fb1e494c6534c9605cabd7be82a9366f6651807c39e0c8f5"
                           "6a315222e5c79fdcfc6acb367266145a69c4ee7c7f8c2527513956fed4091f1a04d36f9c7c207dc7"
                           "9ab64804a0506608f13d4fd2d86bebaa76d0986150fd8dba591cf60a8dd7e063a90e50d20c0f508e"
                           "95a9a67beab96163f5a5744c51c30c1df39d2eac63cb49b1c1ea7d09edb6dfdbbab4e4efdd9713fe"
                           "582da1651f3f7c7767719c421899b862afac87c017a9047db00242abfc60225df22d998d5563af37"
                           "b62cf591b3d949d45e7b1feb5a2e9feedc310875658d9fbb6ceeb926d8ecb4a9b7874e6917077c37"
                           "c13d98270254ca203f426e2220e8367da1e4ff554f361049ad948112d36ce55253ca9f05cedc0faa"
                           "ff4e70a3c0e81b75b7f0f9a83d80a612633b1e845f18b359a4836fdbed6b7b88567f9a8829ca0b39"
                           "7e0520470d8af9d51f90904986e75d49a1bab0c6257318e9b81e20c7a0f94ab2b8ec7505c5cb2a44"
                           "b90b925935a6214dbcd8eb1eaf9fe12395e556bb41712392813bbc1e404ace34e0c04ee57713b395"
                           "119a44f8698f5a404cc13e337e5dcbb21fe05d0dc539e9fe9cb65e8ea163e89b295156d6321c3ebb"
                           "4bf1f1f642e64f11cb6f32008fdcc4741698c15ad4611b5a0577c1cf2501698162616fbd563cbbe5"
                           "b22a4568abac387907789a12318f93249470a28a0ca0cd8c8e0701c70053a763e06a9a6a0f1eb233"
                           "d033be8e357a1b482e7ca288cc64b23128cb2243143b5edf7d7e8a05fe1b91d5bc08d4c7215bb2c8"
                           "fbc5d559b08f6129cd5e8920aec61e086559962215d7b59af97d43cf304368e09f6acb6fbe8e01db");

    // ML-KEM-768 samples noise using a 32-byte seed and a one-byte nonce.
    std::array<std::uint8_t, 33> noise;
    std::iota(noise.begin(), noise.begin() + 32, 0);
    noise[32] = 3;
    check_vector<256, 128>(noise,
                           "7aa03afaa1c5689320755b424e98cb1f290e04c92f28c4268bb29ebac2978a5a8bee7173e10cb552"
                           "8bb1e5f53883556afb980f7035779743bac28bd69e6e149a9af3d8e41f9435f0ccd9710e13ffbf1b"
                           "7371c7dc7ee6b05edf474be7f0f0bde0cee1c0583d666bd8f2a41774fc2f1d65db5ff96761ea17d6"
                           "5c90ecfd23aa3927");
}

BOOST_AUTO_TEST_CASE(absorb_rate_boundaries) {
    static_assert(hashes::shake_xof<128>::rate_bytes == 168);
    static_assert(hashes::shake_xof<256>::rate_bytes == 136);
    std::array<std::uint8_t, 169> data;
    std::iota(data.begin(), data.end(), 0);
    const std::span<const std::uint8_t> bytes(data);
    check_vector<128, 32>(bytes.first(167), "1e552791cc4e93a0d4a8dc47ae49228c2faa869e40e628f6ace477aec3f1ca7a");
    check_vector<128, 32>(bytes.first(168), "f15277eb61c4908d44a2853f3cde071ae2ed7a23461fbe162a1a98cf6875059c");
    check_vector<128, 32>(bytes.first(169), "015be3338c986d9846affa0f94b4afc2a76bc289c709e1a596ec9eccf090a773");
    check_vector<256, 32>(bytes.first(135), "c45dae624ad8a2f5aa7bac9d7557737fd91c96eedb70a6be5574d57a844eade0");
    check_vector<256, 32>(bytes.first(136), "b7ff4073b3f5a8eabd6e17705ca7f6761a31058f9df781a6a47e3a3063b9d67a");
    check_vector<256, 32>(bytes.first(137), "01d90952c642a5eb2a8fc9d713f843a45d7ac05132dddcb2efc9bebc27e37bcb");
}

BOOST_AUTO_TEST_CASE(bit_string_suffix_boundary) {
    // The four SHAKE domain bits fill the block. Keccak's pad10*1 starts on the next block.
    std::array<bool, hashes::shake<256, 256>::block_bits - 4> bits {};
    bits.front() = true;
    bits.back() = true;
    std::array<std::uint8_t, hashes::shake_xof<256>::rate_bytes> tagged {};
    tagged.front() = 0x01;
    tagged.back() = 0xf8;
    std::string shake = hash<hashes::shake<256, 256>>(bits);
    std::string keccak = hash<hashes::keccak_1600<256>>(tagged);
    BOOST_CHECK_EQUAL(shake, keccak);
}

BOOST_AUTO_TEST_CASE(fragmented_absorb_and_squeeze) {
    check_streaming<128>();
    check_streaming<256>();
}
