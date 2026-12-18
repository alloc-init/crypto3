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

#define BOOST_TEST_MODULE pubkey_mlkem768_decaps_test

#include <nil/crypto3/pubkey/mlkem768/decapsulate.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <type_traits>

#include <boost/algorithm/hex.hpp>
#include <boost/test/unit_test.hpp>

#include <nil/crypto3/hash/algorithm/hash.hpp>
#include <nil/crypto3/hash/sha3.hpp>

using namespace nil::crypto3::pubkey::mlkem768;

namespace {
    template<std::size_t N>
    using bytes = std::array<std::uint8_t, N>;

    using decapsulator = decltype(decapsulate);
    static_assert(std::is_same_v<std::invoke_result_t<decapsulator, bytes<2400>, bytes<1088>>, bytes<32>>);
    static_assert(!std::is_invocable_v<decapsulator, bytes<2399>, bytes<1088>>);
    static_assert(!std::is_invocable_v<decapsulator, bytes<2401>, bytes<1088>>);
    static_assert(!std::is_invocable_v<decapsulator, bytes<2400>, bytes<1087>>);
    static_assert(!std::is_invocable_v<decapsulator, bytes<2400>, bytes<1089>>);

    template<std::size_t N>
    auto unhex(const char (&hex)[N]) {
        static_assert((N - 1) % 2 == 0);
        bytes<(N - 1) / 2> out;
        boost::algorithm::unhex(hex, hex + N - 1, out.begin());
        return out;
    }

    // NIST ACVP-Server c719d09ba78c, ML-KEM-encapDecap-FIPS203, group 5, case 86.
    const bytes<2400> dk = unhex(
        "12776fcb35749636668b26cfc7833d6df343466b50e563bc0bcabd48e153034365f0438001ac92f4085a31679ee41485"
        "2cd60c75ac8962c089bd4baeb2190a69cb687f291849503be8188dea36b57be0a0e3948764cc3117b6114362c65b1a46"
        "c64155fde951469a81ee766195d39bb7b82baee8083133cb12333fbe64cdedfa8cb080c857dba16d307f4d593e795ba8"
        "55496a8d5c5a4de382f3aa444c758b3a239681218f8911a7cbd578e6624ed45bcf0c43520960a3254a343b1c38a1063f"
        "3db546a716c6481bcfe66c3c0f061363369869b06ef661b283f421dc937236946011aa10b2e61403081179970a94ba4b"
        "e36386ef48a7e879b8cff938a95993d0e81b3606438190690e2b17ebc463471b1a8b593fca540e56e22bd1057588f126"
        "6948514cd3966b5b4f80832b121729e9e3c989e142d3750e296532e6273af8e16f286cbe4b129980ca32a6710519fbbd"
        "89c318e3043ba79125d8bc0c34e97bea35b92a28b802a6b07f54535491b5ac1458f088a779750a0f2c1c1745cf865515"
        "080b46fa6a71f054c73a538d2f8bcd453496ffeb4f5576383547b20431cdbec9c0a699b3efb818b665b0cac6ba3f9b19"
        "fb886ef8037ff9c87725c5980ae5a257f9c7bdc8c418c28abf50986e1083dcabcfdf855ae58241ccc88253d40f9e6786"
        "d3c195d339af9243017d0739d3526a874b62c6f01f505388284b5e8e3c75527acd7cbc3ff9e6951cab307ce307aed14d"
        "8a2132620085ea46c48b66266026862ec970468b1673962722b100d13297614b18390b3994c061a0721d53366b6a0796"
        "41962985091d58b49300bd91e0306a562bc2122b21f7f4cffa847844f354011bb51e1563999bc50ed8ac19815008960f"
        "21563ef4c5c200ab392c10282ad967b43837856c89eb7812bf4a56d63caaa75252b854cf60482b9575123f617301f782"
        "26d642af06a9d5d73001bac703e7238ee3aa57949dcfda0ba7575e14a39ccfa5351617c3dab9a0464785a8a69d0dccc4"
        "79aa5ccdd4a77ccac909342970e4628eb0bbf69b34fb91a0e2f168293b0e6786648d77a8e34a50bd0162bc59af7f062c"
        "f08ac7f131948b34597d176ff2fc2eb4192498a0381e02a90c133c32cabdaef6b9bac8562f69c7cb03ce9f4b18e6ab5c"
        "f6f19017465a4a2c4758c96d10927bdd8a4cca43079db6cabd87c0ebba1682b7c4242323fbe46a4e366a495bc1b5f0aa"
        "4222c78e78b5c3209f038c9c37858276a3cdcf2952461760790777d5855ab8d4579532ae647a1a39ec038ab1a090b9ce"
        "77f530e4974553ca3b2acb8d489558af490d6654c77739b6f48857008378f89cc5364b6260f315f3d76e43d03ef322c6"
        "8d4989de78096c90a2364166dc6c8a4c98b1e051959c69ca3aaa3953817326e7045dc61f66ab0c419abdbc444ff6c72c"
        "6d3072ca3aa1412205633524d4a3701fc40477009cc82381419151b6b623ed345f17225fbe355b1c70144f971c39d3ca"
        "0fe97d74368d1e817f904214361684564c05f32571ae213caa3577e07248de758fb9016d7a32908e015e2c8c5a3f07b4"
        "8ac8389f3b39e2ca54761550b5035216e377f3f634dab414f48612196266d3427c88e8687be4410251a42c28749a653e"
        "1c577f6808693936c26d4131ae009b95d050841756b1a23a0d4155cc05c5b6041f61b54ae1e58075ec899bc93b7772b9"
        "c70a1b61a1b1061bcae2922898a46bad93628f01b4cdaaba8bb5258f06a9ef0abea0b7857c2a72b3952ec32841033aaa"
        "e7930c9766533024bbf554304e93a5209b8d03914283a450fe275ee4bca7d301628303761a9253bbd40d4ae3add4763d"
        "e49aa18a16b29840664bb31b1117899fc3564783c348d28a15597f84344bc3d6a3a7b8a71298472aba9a3e0719981480"
        "4554273e017fa089b61e575067ab9a78617dd7304450e1a975a4895f904c0d76100e64589152426aaba169b3654a156e"
        "2d32a46c6398734706df68bba254c295172d69b921645b999e5352f2e260dbda165bdc290af998964b97cfb23f7c2cc9"
        "1e0a098507cced6b46058c2f111071f9f16226d3648fa3234b2c2a8e97038d5aa3b716189471a95a046d9059239dfaaa"
        "1ceba7c7909fc77641ddb2ae574b1b29f7b9258c0a3d632cfb11b52267baf4ac6a64608dc84b6ece9b5e8af9b3b00c45"
        "1d29a7b4b5b5b5284f38ea30408255ead83f23f3a3ba3895e3e59ce5907c9d646339d9804ff883af588cd5480e37f619"
        "be0064fe83ac707323b37a4f7570c08e074b18669c96da2e841a960fb435f82853e7745a3406335518353ea13455128a"
        "51011717ca9cd9f29e40344db085437e151fff72a8c0b70af866b6ca309e90abc4d9008939740c163941cac8ad209269"
        "ec9c0c9027c8399c254df10b3bb625eedb269b2679f1705ad34ba8b7e8c5c53987a749358ff64f25807f637b4c420a58"
        "d71300a9636880d9a35c7b4c9d08ad40691000f570ddb48b9b25c1d6a7872cca8afcaa0bad776127e0ce1df111fc80c3"
        "69e2aa57b4ae43cc7fdbea960980958af15811f8c0eb8880b7844cdfa16228298e6cec727988580165203e63a7ef7c83"
        "ade1c9d3fc7753a423882cb6cd6a2c0db1cb2af30e93ab7d1a0a336542a97b06a349a37f9a2a1b77b58d40c83d693a15"
        "a480b296b606861093db905c5d960cae4aad6e251643292c4430aeae3a1c56f16a81f9c4ea4aa6ccf58c8490ae648808"
        "7eb17acd71b9c7d4c17276c964e47dd6a74fa33b0b48433e009b3327720deff537e800b5c7a09d3a647982237ef71880"
        "fd9a8f57d7684ce52f96516a2228847b5837ead55c6a6671c0240f13508cfca4b63229872ae2bb77245fa7f20bc72855"
        "43e0c2a0cc686ba95bc5f2bafc604b8533a0992b8ff9c90cc051679fa79d3fc18fb8766b4b6ac8f936aaebdb6b74d420"
        "0a41a1c4649580e5aa7f8b86633642e49b1c14a550c9a7bf8bf2ce0bf03347da106c970974ec4fdf995a411284f6fa6c"
        "51f196f6ab9d4cf3946c7abaa57873daf29b1d226e9e51b984b2a9e352441e2ca0c5a2087e703933b4a5b7d728d11ccb"
        "ed649bc8f52ade00aff0e107b836c9c3b8b1a01c1357100fcd57b0cc352b921986ee82c1cc115926b47c3cd2ac45f853"
        "6d43af299c029db74aded39e9e0a7759aacd4b656b91402a38313f916960c1bb3774459cd8eb9fd69c3aef3238d317aa"
        "b040c01a56651ff9be1585878cc00ed5a0bb80b117ce29c94e835c24505f85816693fb03f010aba77665dc20afc08b95"
        "e10e206378059eff82b7a593fb892a46429fc1451e29ce010b5dd3f5403b408990522f7cfa4f35e38548d027759ee183"
        "43cdd47cf159b2badd1fc06e776bbb2bb5c433c2296402dea89f1b050fa8ff01d2d7ff24efbc7036cc015c5810443353");
    const bytes<1088> capsule = unhex(
        "889e8a918b50d0ac92ab75b86d1c9bb527f8996d6010133907b6a5a7ab4e12be0ec454f503dfae5f587fbab550984ce4"
        "d056b8b8d0574bdf9ad1656f8045fa31cbae0d33c7e2e9fcb98105d6a2debd57126873d8eec5e51f366a8645f2d690e5"
        "55a8d65ee7657f02e856adf931f3bef4dc543b6df0dd3dbe780e6d59d4e4da4d06366fc3abcc92e169b8af8ec735f457"
        "ac199b9564ad77667e32c7b6653e039b2c7b022488c58aafc6d8920376dc2792e36e18aa28ba68487e9287b883a995a0"
        "b12f1d2fef1e079864e834d2214d422853fb96a7f87cc72298f60f267e6c05076ae67f36493033c457d624e888df8b7b"
        "a6159d682c5012c61dd63c3cf2a04f0ceb5040c5316c4ea0acc55bba6a25e4fce16b546c47ff7050d691c824c4492e9d"
        "e6fbf65f38058cb8123b98908a93605b5e624bdd02c983d911e9fa397109998477ec29207da724101bbc2c240ca1f722"
        "46fdcabfbb9491f4efe64e30693e16ab4516ba1a603fc335fa30b5aeb66d0485ad9c980f3011a3c411319f35f4060ecc"
        "3686534db9c66daa4f2368920185e63c6a40773902dbf19e1ab57ec3a63b048f744d128b3d90623d619bf3a8fd00ff13"
        "ed1b8c26964e5533c4fe38486a9b035735591f4f9afa9700772bf30320e9f6360150ef71bdcc997cd82084debc26e329"
        "90512c82d7f65839695f5395a1d25ce543022e65b376df36759eda0f81129a6bc1387ea4fe2379b8da56b6a44d53a859"
        "fbd2bab8dd3bef50a49a28f1668b053983d727bd744c07e008e9130fb426b9dc9cd34ce9a04cdbdaa5fe0e463575155e"
        "2d0342397f97bf1202c3d79264bcddd0e2922b4adc6171669cd6f9ed973ac7f42a68fc250e278d6b55f70820921cf3b3"
        "c0d4954c0e8781e69f8af1d351676701946492c205ee65287fd669d4b8924b99ab7c7da77449bab7f14015540d9d5940"
        "26e779b8209f84357099c0198a0056c2d950f1e1902c7d51566368e977be47b387d35d1a3a75d7d23f434c59c229246a"
        "64ff97f55792a37b70827f77226e7fcaef7affcdec44dcc4c44979da47bbcb86a26a8b79e7736fc64a0a9f4ea46feca7"
        "53e904fa55d55c55e586e2754f83e8a4388758e6e35ab77d0131797450feaf7d0164fbba81175cf75486f0f65b7482be"
        "1fdccfbb8315f319bfe35af822a9df460063308c6bdec6aabddf07108d4c616865608f994626b110818091e2e0eb6999"
        "7461aeed4e2d57bcc02093127d1a7320df9873377f572e7ba23eb5516607c4052168243b80a4fe2f06c1a3915c33ecc4"
        "284ff695664e32ef10ba109e84df495c6615316f1784c75948528129cf54e150a3a2ee67117b126c21b7402526df2c2d"
        "2bdb27f301cc85b138ede87f28014d6101faf9689a51f0621a1b6a597c4048d5f4489bf237e0c7126fcd0df096036d19"
        "95eb9b8404ad304b7dc45f36ab8b1aa376f0a8423cdef848188e4cdd75d5ea219d9b58d93cf6f4e5c275020b7930a86f"
        "71807cf624cfd066dd27eb0aa42f7554e8b21bdaa2d02d319de2a45bd90ce5d1");
    const bytes<32> shared_secret = unhex("b7b86cecd1b330e902fa7f1b444d128ad918270b188c8444d84ffa2c0d72b936");
}    // namespace

BOOST_AUTO_TEST_CASE(nist_decapsulation) {
    BOOST_CHECK(decapsulate(dk, capsule) == shared_secret);
}

BOOST_AUTO_TEST_CASE(reuse_expanded_key_for_randomized_round_trips) {
    const auto ek = std::span {dk}.subspan<1152, 1184>();
    const auto first = encapsulate(ek);
    const auto second = encapsulate(ek);
    BOOST_REQUIRE(first && second);
    BOOST_CHECK(decapsulate(dk, first->capsule) == first->shared_secret);
    BOOST_CHECK(decapsulate(dk, second->capsule) == second->shared_secret);
    BOOST_CHECK(decapsulate(dk, first->capsule) == first->shared_secret);
}

BOOST_AUTO_TEST_CASE(implicit_rejection_uses_z_and_the_entire_received_capsule) {
    // Reference outputs from Python hashlib.shake_256(dk[-32:] + damaged).digest(32).
    // Byte 7 is the shielded-bitcoin recovery test mutation. Bytes 959 and 960 straddle u and v.
    const auto check = [](std::size_t index, const bytes<32> &expected) {
        auto damaged = capsule;
        damaged[index] ^= 1;
        BOOST_CHECK(decapsulate(dk, damaged) == expected);
    };
    check(0, unhex("436ee1991eaa56fc2b46378905c53913b615adab2fd52ec484565a6d026f1612"));
    check(7, unhex("453b69ef21707da32fbbcdac0ce55bdeae38badb870857f34e5577457cbe8bd4"));
    check(959, unhex("08b4c2e4a404a65b0b07489985e6d375a50c36add2d8605b331c8f78b67f9cfe"));
    check(960, unhex("6e63697908dc3f4301bde0c48beb6fc6b4f8b4d5fe4d0aca2a3eeea8fda6170c"));
    check(1087, unhex("8c54b051d53eff5c80658bc646d85263e70067cfe83e9dc4c4db386840864083"));

    auto other = dk;
    other.back() ^= 0x80;
    BOOST_CHECK(decapsulate(other, capsule) == shared_secret);
    auto damaged = capsule;
    damaged[7] ^= 1;
    BOOST_CHECK(decapsulate(other, damaged) ==
                unhex("936bfb9c113fb5a47e2c37a1cf5022f2f3abf09488390597f8b437de226dcc03"));
}

BOOST_AUTO_TEST_CASE(every_fixed_length_capsule_yields_a_secret) {
    bytes<1088> input {};
    BOOST_CHECK(decapsulate(dk, input) == unhex("a647c8870ee5694a33421ba60dc4bceebee47bc59a1fe6dc976e96dc322d73b0"));
    input.fill(0xff);
    BOOST_CHECK(decapsulate(dk, input) == unhex("820c3edd5ace22d2714637300e6174b823b8c971f7f6ef3ab0e833f7fc6bf6b0"));
}

BOOST_AUTO_TEST_CASE(invalid_key_is_an_input_error) {
    auto bad = dk;
    bad[2336] ^= 1;    // Alter the stored hash of the embedded public key.
    BOOST_CHECK_THROW((void)decapsulate(bad, capsule), std::invalid_argument);

    // A noncanonical public coefficient is invalid even with the corresponding hash.
    bad = dk;
    auto ek = std::span {bad}.subspan<1152, 1184>();
    ek[0] = 0x01;
    ek[1] = (ek[1] & 0xf0) | 0x0d;
    nil::crypto3::hash<nil::crypto3::hashes::sha3<256>>(ek.begin(), ek.end(), bad.begin() + 2336);
    BOOST_CHECK_THROW((void)decapsulate(bad, capsule), std::invalid_argument);
}
