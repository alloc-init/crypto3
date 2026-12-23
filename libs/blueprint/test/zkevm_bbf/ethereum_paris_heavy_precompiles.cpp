#define BOOST_TEST_MODULE blueprint_ethereum_paris_heavy_precompiles

#include <algorithm>
#include <array>
#include <cstdint>
#include <limits>
#include <string_view>

#include <boost/test/unit_test.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/ethereum_paris_heavy_precompiles.hpp>

namespace {
    using namespace nil::blueprint::bbf::ethereum_paris_detail;
    using namespace nil::blueprint::bbf::ethereum_rlp;

    bytes hex_bytes(std::string_view hex) {
        bytes out;
        auto nibble = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; };
        for (std::size_t i = 0; i < hex.size(); i += 2)
            out.push_back(static_cast<std::uint8_t>(16 * nibble(hex[i]) + nibble(hex[i + 1])));
        return out;
    }

    bytes modexp_input(const integer &base, const integer &exp, const integer &mod, bytes operands = {}) {
        bytes header(96);
        std::size_t end = 32;
        for (const auto &length : {base, exp, mod}) {
            const auto digits = big_endian(length);
            std::copy(digits.begin(), digits.end(), header.begin() + end - digits.size());
            end += 32;
        }
        header.insert(header.end(), operands.begin(), operands.end());
        return header;
    }

    void check(const precompile_result &actual, std::uint64_t gas, bool success, const bytes &expected) {
        BOOST_CHECK_EQUAL(actual.gas, gas);
        BOOST_CHECK_EQUAL(actual.success, success);
        BOOST_CHECK_EQUAL_COLLECTIONS(actual.output.begin(), actual.output.end(), expected.begin(), expected.end());
    }
}    // namespace

BOOST_AUTO_TEST_CASE(modexp_prices_and_returns_right_padded_operands) {
    check(paris_modexp({}, 199), 199, false, {});
    check(paris_modexp({}, 200), 200, true, {});
    check(paris_modexp(modexp_input(1, 1, 2, {3, 4, 1}), 200), 200, true, {0, 81});
    check(paris_modexp(modexp_input(1, 1, 1, {3, 4, 19, 255}), 200), 200, true, {5});
    check(paris_modexp(modexp_input(0, 0, 1, {13}), 200), 200, true, {1});
    check(paris_modexp(modexp_input(1, 1, 2, {3, 4}), 200), 200, true, {0, 0});

    // EIP-198 Fermat vector, priced under EIP-2565 in Paris.
    auto operands = hex_bytes(
        "03fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2e"
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f");
    auto data = modexp_input(1, 32, 32, operands);
    bytes one(32);
    one.back() = 1;
    check(paris_modexp(data, 1359), 1359, false, {});
    check(paris_modexp(data, 1360), 1360, true, one);

    // A 33-byte exponent with a zero head still has 8 adjusted iterations.
    operands.assign(1 + 33 + 96, 0);
    operands[0] = 2;
    operands[33] = 3;
    operands.back() = 13;
    data = modexp_input(1, 33, 96, operands);
    bytes eight(96);
    eight.back() = 8;
    check(paris_modexp(data, 383), 383, false, {});
    check(paris_modexp(data, 384), 384, true, eight);
    // Set the first byte of the 32-byte head while preserving the low byte.
    operands[1] = 1;
    data = modexp_input(1, 33, 96, operands);
    bytes eleven(96);
    eleven.back() = 11;    // 2^(2^256+3) mod 13.
    check(paris_modexp(data, 12288), 12288, true, eleven);
}

BOOST_AUTO_TEST_CASE(modexp_full_width_lengths_and_prover_capacity) {
    const integer huge = integer(1) << 255;
    const auto all_gas = std::numeric_limits<std::uint64_t>::max();
    check(paris_modexp(modexp_input(huge, 1, 1), all_gas), all_gas, false, {});
    check(paris_modexp(modexp_input(0, huge, 0), 200), 200, true, {});
    check(paris_modexp(modexp_input(0, huge, 1), all_gas), all_gas, false, {});
    check(paris_modexp(bytes {1}, all_gas), all_gas, false, {});    // Right padding extends the first length.
    const auto data = modexp_input(1, 1, 33, {2, 1});
    check(paris_modexp(data, 199, 32), 199, false, {});
    BOOST_CHECK_THROW(paris_modexp(data, 200, 32), precompile_capacity_error);
    check(paris_modexp(data, 200, 33), 200, true, bytes(33));
    BOOST_CHECK_THROW(paris_modexp(modexp_input(0, 0, 4097), 100000), precompile_capacity_error);
    bytes modulus_one(34);
    modulus_one.back() = 1;
    check(paris_modexp(modexp_input(0, 33, 1, modulus_one), 200, 32), 200, true, {0});
}

BOOST_AUTO_TEST_CASE(blake2f_eip152_vectors_and_failure_gas) {
    // Official vectors 4-7, with the string "abc" in the first message word.
    bytes data(213);
    const auto h = hex_bytes(
        "48c9bdf267e6096a3ba7ca8485ae67bb2bf894fe72f36e3cf1361d5f3af54fa5"
        "d182e6ad7f520e511f6c3e2b8c68059b6bbd41fbabd9831f79217e1319cde05b");
    std::copy(h.begin(), h.end(), data.begin() + 4);
    data[68] = 'a';
    data[69] = 'b';
    data[70] = 'c';
    data[196] = 3;
    data[212] = 1;
    auto zero_rounds = hex_bytes(
        "08c9bcf367e6096a3ba7ca8485ae67bb2bf894fe72f36e3cf1361d5f3af54fa5"
        "d282e6ad7f520e511f6c3e2b8c68059b9442be0454267ce079217e1319cde05b");
    check(paris_blake2f(data, 0), 0, true, zero_rounds);
    data[211] = 0x80;    // High bit of the second little-endian counter.
    zero_rounds[47] ^= 0x80;
    check(paris_blake2f(data, 0), 0, true, zero_rounds);
    data[211] = 0;
    data[3] = 1;
    check(paris_blake2f(data, 32), 1, true,
          hex_bytes("b63a380cb2897d521994a85234ee2c181b5f844d2c624c002677e9703449d2fb"
                    "a551b3a8333bcdf5f2f7e08993d53923de3d64fcc68c034e717b9293fed7a421"));
    data[3] = 12;
    check(paris_blake2f(data, 11), 11, false, {});
    check(paris_blake2f(data, 12), 12, true,
          hex_bytes("ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1"
                    "7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"));
    data[212] = 0;
    check(paris_blake2f(data, 12), 12, true,
          hex_bytes("75ab69d3190a562c51aef8d88f1c2775876944407270c42c9844252c26d28752"
                    "98743e7f6d5ea2f2d3e8d226039cd31b4e426ac4f2d3d666a610c2116fde4735"));
    data[2] = 1;    // 268 rounds, encoded in big-endian order.
    check(paris_blake2f(data, 267, 100), 267, false, {});
    BOOST_CHECK_THROW(paris_blake2f(data, 268, 100), precompile_capacity_error);
    data[1] = 0x10;    // Over one million rounds.
    BOOST_CHECK_THROW(paris_blake2f(data, 2'000'000), precompile_capacity_error);
    data[1] = 0;
    data[212] = 2;
    check(paris_blake2f(data, 1000), 1000, false, {});
    data[212] = 0;
    data.push_back(0);
    check(paris_blake2f(data, 1000), 1000, false, {});
    data.resize(212);
    check(paris_blake2f(data, 1000), 1000, false, {});
}
