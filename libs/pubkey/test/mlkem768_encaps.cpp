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

#define BOOST_TEST_MODULE pubkey_mlkem768_encaps_test

#include <nil/crypto3/pubkey/mlkem768/encapsulate.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <numeric>
#include <string>
#include <type_traits>
#include <utility>

#include <boost/algorithm/hex.hpp>
#include <boost/test/unit_test.hpp>

#include <nil/crypto3/hash/algorithm/hash.hpp>
#include <nil/crypto3/hash/sha2.hpp>

using namespace nil::crypto3::pubkey::mlkem768;

namespace {
    using address = std::array<std::uint8_t, 1184>;
    using randomness = std::array<std::uint8_t, 32>;

    static_assert(!std::is_invocable_v<decltype(encapsulate), std::array<std::uint8_t, 1183>>);
    static_assert(!std::is_invocable_v<decltype(encapsulate), std::array<std::uint8_t, 1185>>);
    static_assert(!std::is_invocable_v<decltype(encapsulate_with_randomness), address, std::array<std::uint8_t, 31>>);
    static_assert(!std::is_invocable_v<decltype(encapsulate_with_randomness), address, std::array<std::uint8_t, 33>>);
    static_assert(std::is_same_v<decltype(encapsulation::capsule), std::array<std::uint8_t, 1088>>);
    static_assert(std::is_same_v<decltype(encapsulation::shared_secret), std::array<std::uint8_t, 32>>);
    static_assert(!std::is_copy_constructible_v<encapsulation> && !std::is_copy_assignable_v<encapsulation>);

    template<std::size_t N>
    auto bytes(const char (&hex)[N]) {
        static_assert((N - 1) % 2 == 0);
        std::array<std::uint8_t, (N - 1) / 2> out;
        boost::algorithm::unhex(hex, hex + N - 1, out.begin());
        return out;
    }

    std::string sha256(const auto &input) {
        return nil::crypto3::hash<nil::crypto3::hashes::sha2<256>>(input);
    }

    // OpenSSL ML-KEM-768 public key exported by the wallet for d || z = 00..3f.
    const address wallet_key = bytes(
        "298aa10d423c8dda069d02bc59e6cdf03a096b8b3da4cab9b80ca4a14907672ccef1ec4faf234a0bc5b7e9d473f2b313"
        "3b3b26a1d175cb67a7805919699c02f76531b99c5f89180704bb4ca4535c5b8972679c660a07c5e514b87009c862eb8f"
        "5157695efb3fc40a9def6b81c1cc02a249ae4f094ad0d9bd3485c1c1c68080520a7c8c632032cee738154e5c5176c07d"
        "a56024776a430fe76eacf665a3f7b832102215bc82f10939c8355704336a8fac1d81e4bb0485aa5d7c74d6b59bbe5c5e"
        "972a0d8bac411b55b5d5557cd680a1a8f71b4eb86bc48c9a0509731a54bd9d7290b27963e4372dc9b199cfdcac0b01ac"
        "d28a62395112e4c43648d622c48c8234d01440e8cc376c927f23a5afc9ac0474c662274e424525c8552ece3b3fe26516"
        "de901bc7d515bde89558e626c95c80b93342f8010004f39e6c6c94871c5e344cab3966c835f9a96a59afd31c40286b38"
        "b1c1a78470bab947518934453ce86736a919f1f5a6d510a86f5454fc3980cb5c765bd2bd5f7b36b1410d6635c8ceb47c"
        "4dda0d76a28eac939c71c3024804866c71626658442163c2c22117e50acefce6378a985652302a4ef0c2ce0cc716b779"
        "6e2b6b2e3777dfa1ac3da259a31b5a9b530f8cb638a81a62ac301849abaf95a7301bda30068909bfdb7e67dbccbb38a5"
        "551a25b1a3a0f685748ad5753d8880f0016c627486166384c5571fe2365900364d038311e2d875db366686932b5ec602"
        "430a369e87a6ef5c338786657825bd4c057aceb923eb0935e6905e63b4ced7f80857a773dd64b150d26612ea9ac12052"
        "db2017bf1843ccb4b3281b690dc728adfa85c00281b8e3c09287335f856b4fc2892f69a2f57921ada01914c40988662d"
        "57769662a786351b9b66493dab79594d986de2100d65ba0ff4ea58b81538d24a4435a258fac25404aa7f41f658b13850"
        "65e158dcb60115732720f40459aaac15e406953a90ac52997d1ccd070060efc65db9e653354467fad56ec713c86e7540"
        "c423acf2669f52fa6f4ac6888d871ef3e847c029a8aafbb92e17b24aa079b1f419ba6175b442afb11909d4a56b70a033"
        "5b28739218aa7c9348e2c3c2f3eb3d15a41e6417c0dd94bfeb21419b311a7bb13a180bbe833218a9a6b17447cc85f225"
        "859587a73077049acbcfd44d0f025438e15d1538270d586e1bf83192a9459cf63c0e972f85297679831ecf121509851c"
        "b8340f6f107b0fa1a0efd1b36a8189bc085c4f5cb784e553f41b918f80397ce1956f785bee377ca9aa8be6998ada30c2"
        "6b7c3d8c6b55254cc96203b20c42aee0ac4e1ebb408e49a9e3f879d0ab0785eb7025425d1305a2299c015e120d163b0e"
        "19494ce57253d0246d182745cb8197ab7438b3c1bb7972bec5a306eba3567855c014699fef65ae54c770a0d85c18400c"
        "f642aedc660777ba4b138502bd5a7812f621f84a48296b98dd4322b6f15828b8a8f0e00a8ba44a53c3a8b143571b0740"
        "abd567daf1cde9c79c204b6d5e259d1766a31bbbcb4e6a05cf4502176b301c1c2f41247750157bcec85e809b30a4d60d"
        "7747cdd0f5b99aa8c826987517793aaa8080a0b124a8558df72bbe37b75f4edbb6be8216d6c633fb2b2280e25113d869"
        "5e43481c3eeb397eb192505229b67a201ea893c3e2cb32da8bc342fa4dea0578");
}    // namespace

BOOST_AUTO_TEST_CASE(wallet_prover_uses_exact_randomness) {
    BOOST_REQUIRE_EQUAL(sha256(wallet_key), "0b7934c83125c788995e2ba6bd761e33046b3e40571be53e023309a29f398cc9");
    randomness m;
    std::iota(m.begin(), m.end(), 128);
    const auto first = encapsulate_with_randomness(wallet_key, m);
    BOOST_REQUIRE(first);
    BOOST_CHECK_EQUAL(sha256(first->capsule), "1f16e217ad23771f7f72522c602dcf10cd1e2eea2648e72d29c1255a3949c33e");
    BOOST_CHECK(first->shared_secret == bytes("ef91db44b6cd5b2c50f483481a3d6e2a08cc149764fcb8dc568851332da45ed9"));

    const auto again = encapsulate_with_randomness(wallet_key, m);
    BOOST_REQUIRE(again);
    BOOST_CHECK(again->capsule == first->capsule);
    BOOST_CHECK(again->shared_secret == first->shared_secret);
    m.back() ^= 1;
    const auto changed = encapsulate_with_randomness(wallet_key, m);
    BOOST_REQUIRE(changed);
    BOOST_CHECK(changed->capsule != first->capsule);
    BOOST_CHECK(changed->shared_secret != first->shared_secret);
}

BOOST_AUTO_TEST_CASE(fips203_known_answer) {
    // NIST ACVP-Server, ML-KEM-encapDecap-FIPS203, tgId 2, tcId 26 (c719d09ba78c).
    const address key = bytes(
        "018a1fc1e2bd2c86099ca1558111661dfc88832419cbeb09e5353c0d210fe7b8460807938f694247b9ab59f302410884"
        "8586ad27e376fc4abca36a300463015b470e819abd6da451a00ca1a4ca85fdab1c348b0640c03f64225e475957e515c2"
        "091c4c7b7c0307662a734cc9c39a6dbf3085a7a671cbc45e4124560d4b9acef99bcbf4364fb59ef725bf7e68c41cc52d"
        "df788ab70c08bcb8723442484bdb4ead3863a3ccc385c83d466aac1920a825c1208384059fac353516cd259cba5bb13f"
        "8052ca89c4c8cf032906442d623c3fad02112a176576dc0af3c2b0f52cb33d69178d09ceba52a641c87b21338c66f1b0"
        "f8c7a39ce46a4c33047f0a5d0f34b3857461dc073e3b4c8e73e453c8e09f9c2b283d349e304c8d1f4a73b45026b8477e"
        "217a0ba28669410b913928ccdb03aefd0c8b4ae5c8c4165e1802c334d68f53f5bfd86aa1ef432e83b8ab34157a27e782"
        "37c81ba70c8ed21827fe2849c5271f443218b112b4fec66095b74a64cba9a9c07713fcc646025787182d03589e209a5e"
        "b671833bea59f6493fa4643393e34579e88aed44c5bb77c9fd6b8f4e214227f825f8e22135530d94c19ec309509da094"
        "f9b3a9272117617132d0f16c7d78bb56145b3bd26be33ac68379a4ef81bf348bc6f4f9178c4a85411b5cebcc02de10c0"
        "db133b2b64c96154b4ce48bb77acb130f3005f90810e4a8c02ca81a9178a19d81cd3a120920088b18322962980a0c376"
        "7d49a5b29313e8c65875675774f5b34c2a2a03ac2ab11595eae43e1d2c3d5fc753da454cfbca3601aba7a130cff84a6e"
        "a82526fda8c2e267a39e054ce43167e3b7a90b6088646c786e0a3c0d4a4e0d24279ca857f0539ede0a2536acbd1fe25d"
        "b105a174babb2f5b462ef05b4b61818db60d261a95737b0659c376d2589f787a1f5187cea0d44578192829ac8cb9089d"
        "d5d95e03388e86600294869a88b8583c49c3013a7a9012997aa31441409a64c611541c3e70b55d28fa83dd4b6d02ab33"
        "14724fb2b60b38f5cdb6f647ec067c80697b8bf1b7f0ab8753919d90b24966497d2e46b6952966cfbca43296ba4ed215"
        "14f991aef705a39a02efe86d1dc547622c48176716565036ff54923758218ec0872fa0643382a3fe5392cb326b47bcc1"
        "3d5a16956c93330b44f4345314b5c80adc00e3427ba3a62b39e5579781591f71925c7bbe246a0aae119b1865751feb27"
        "d280bd316013002496b9f7929869b308f76cc5590a96f54bb0dac28a323831a251b2e65da3415272e91bb03453b71275"
        "beec997318b08c327248208a9d7ba3d8e94d5f31c1f4f0476dc48ad5473fb6662243d71c9939926d6783f774bd723718"
        "8b0b585b4315fa209b2e78980ff8586372cb926a0ed97a018ad1c3e0820abbb05d97e6cf7f42b160d874e27037163a62"
        "9d2b1e84851cee2793720113faf8b79fa3abf232448b71cba6e931120bceaa1363fb678985a20802bc6fb5a2c846ba1c"
        "404cbe0a1b9da6c482b00a288df11d47c906aec63281b170e775bc7555a50f49c8cae3698bb372a447242ac22a836cc4"
        "519b7b53ba1ec02b583a4320f39a4ee2ac80da994e989c8c88891c22c720c2e700d8a43d859a1c302b58ba31a8c0e0ab"
        "cbbbb57626cb6aea0f9898c3d99d7754bdaea7c07b21f23b899db09539e4a021");
    const auto m = bytes("e6fdbf2bfa64beeac0fc8b546bdf79004a222e0aa372258f1f403246603258de");
    const auto result = encapsulate_with_randomness(key, m);
    BOOST_REQUIRE(result);
    BOOST_CHECK_EQUAL(sha256(result->capsule), "bae62bf4f1e6fbdab0942c3fba15d785e21b7eec37d82ed4bfce24baddc91a70");
    BOOST_CHECK(result->shared_secret == bytes("35ef26ba6059871449db4367b76aac203869e75362f6e6af7864af6e0de22c88"));
}

BOOST_AUTO_TEST_CASE(modulus_check_covers_every_public_coefficient) {
    const randomness m {};
    for (std::size_t i = 0; i < 3 * 256; ++i) {
        address key {};
        // Place 3329 in exactly one of the two 12-bit fields of a three-byte group.
        const auto offset = 3 * (i / 2);
        if (i % 2 == 0) {
            key[offset] = 0x01;
            key[offset + 1] = 0x0d;
        } else {
            key[offset + 1] = 0x10;
            key[offset + 2] = 0xd0;
        }
        BOOST_REQUIRE(!encapsulate_with_randomness(key, m));
        BOOST_REQUIRE(!encapsulate(key));
    }

    // The largest canonical value is 3328. The matrix seed is an unrestricted byte string.
    address key {};
    key[1] = 0x0d;
    std::fill_n(key.end() - 32, 32, 0xff);
    BOOST_CHECK(encapsulate_with_randomness(key, m));
    key[0] = 0xff;
    key[1] = 0x0f;
    BOOST_CHECK(!encapsulate_with_randomness(key, m));
    BOOST_CHECK(!encapsulate(key));
}

BOOST_AUTO_TEST_CASE(randomized_encapsulation_uses_fresh_randomness) {
    const auto first = encapsulate(wallet_key);
    const auto second = encapsulate(wallet_key);
    BOOST_REQUIRE(first);
    BOOST_REQUIRE(second);
    BOOST_CHECK(first->capsule != second->capsule);
    BOOST_CHECK(first->shared_secret != second->shared_secret);
}

BOOST_AUTO_TEST_CASE(moving_an_encapsulation_clears_the_source_secret) {
    encapsulation original;
    original.capsule.fill(0x41);
    original.shared_secret.fill(0x57);
    encapsulation moved(std::move(original));
    BOOST_CHECK(original.shared_secret == randomness {});
    BOOST_CHECK_EQUAL(moved.capsule.front(), 0x41);
    randomness expected;
    expected.fill(0x57);
    BOOST_CHECK(moved.shared_secret == expected);

    original = std::move(moved);
    BOOST_CHECK(moved.shared_secret == randomness {});
    BOOST_CHECK(original.shared_secret == expected);
    BOOST_CHECK_EQUAL(original.capsule.back(), 0x41);

    auto &self = original;
    original = std::move(self);
    BOOST_CHECK(original.shared_secret == expected);
}
