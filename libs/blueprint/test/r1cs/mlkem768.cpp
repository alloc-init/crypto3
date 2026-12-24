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

#define BOOST_TEST_MODULE r1cs_mlkem768_test

#include <nil/blueprint/r1cs/components/pubkey/mlkem768/mlkem768.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <numeric>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include <boost/algorithm/hex.hpp>
#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/fields/bls12/scalar_field.hpp>
#include <nil/crypto3/algebra/fields/goldilocks.hpp>
#include <nil/crypto3/hash/algorithm/hash.hpp>
#include <nil/crypto3/hash/sha2.hpp>
#include <nil/crypto3/pubkey/mlkem768/encapsulate.hpp>
#include <nil/crypto3/pubkey/mlkem768/keygen.hpp>

namespace {
    namespace r1cs = nil::blueprint::r1cs;
    namespace impl = r1cs::components::detail::mlkem;
    namespace native = nil::crypto3::pubkey::mlkem768;
    using field_type = nil::crypto3::algebra::fields::bls12_scalar_field<381>;
    using value_type = field_type::value_type;
    using builder_type = r1cs::circuit_builder<field_type>;
    using system_type = nil::crypto3::zk::snark::r1cs_constraint_system<field_type>;
    using kem = r1cs::components::mlkem768<field_type>;
    using byte_type = kem::byte_type;
    using variable_type = kem::variable_type;

    template<std::size_t N>
    auto input_bytes(auto &builder, const std::array<std::uint8_t, N> &bytes) {
        std::array<byte_type, N> result;
        for (std::size_t i = 0; i < N; ++i) {
            for (std::size_t j = 0; j < 8; ++j) {
                result[i][j] = builder.allocate([&] { return value_type {(bytes[i] >> j) & 1}; });
            }
        }
        return result;
    }

    template<std::size_t N>
    auto read_bytes(const builder_type &builder, const std::array<byte_type, N> &wires) {
        std::array<std::uint8_t, N> bytes {};
        for (std::size_t i = 0; i < N; ++i) {
            for (std::size_t j = 0; j < 8; ++j) {
                const auto bit = builder.value(wires[i][j]);
                if (!bit.is_zero() && !bit.is_one()) {
                    throw std::runtime_error("Non-Boolean ML-KEM output");
                }
                bytes[i] |= static_cast<std::uint8_t>(bit.is_one() << j);
            }
        }
        return bytes;
    }

    std::string sha256(const auto &bytes) {
        return nil::crypto3::hash<nil::crypto3::hashes::sha2<256>>(bytes);
    }

    template<std::size_t D>
    auto native_encoding(const impl::params::polynomial &coefficients) {
        std::array<std::uint8_t, 32 * D> bytes;
        impl::params::encode<D>(coefficients, bytes);
        return bytes;
    }

    // Test each row immediately, with only the part of the witness allocated so far.
    // Retain a mutation until some row rejects it, then stop checking that mutation.
    struct row_checker {
        std::size_t primary_input_size;
        std::size_t auxiliary_input_size;
        std::span<value_type> primary;
        std::span<value_type> auxiliary;
        std::vector<variable_type> pending;
        std::size_t rows = 0;

        void add_constraint(const builder_type::constraint_type &row) {
            ++rows;
            if (auxiliary_input_size > auxiliary.size() ||
                !row.is_satisfied(primary, auxiliary.first(auxiliary_input_size))) {
                throw std::runtime_error("Unsatisfied ML-KEM row " + std::to_string(rows));
            }
            std::erase_if(pending, [&](variable_type wire) {
                if (wire.index > primary_input_size + auxiliary_input_size) {
                    return false;
                }
                const auto contains = [&](const auto &expr) {
                    return std::ranges::any_of(expr, [&](const auto &term) { return term.index == wire.index; });
                };
                if (!contains(row.a) && !contains(row.b) && !contains(row.c)) {
                    return false;
                }
                auto &value = wire.index <= primary_input_size ? primary[wire.index - 1] :
                                                                 auxiliary[wire.index - primary_input_size - 1];
                const auto saved = value;
                value = value_type::one() - value;
                const bool rejected = !row.is_satisfied(primary, auxiliary.first(auxiliary_input_size));
                value = saved;
                return rejected;
            });
        }
    };
}    // namespace

BOOST_AUTO_TEST_SUITE(r1cs_mlkem768_test_suite)

// OpenSSL ML-KEM-768 with d || z = 00..3f and m = 80..9f. Compare every output byte
// against the native Crypto3 implementation and verify the independent wallet vectors.
BOOST_AUTO_TEST_CASE(derive_public_key) {
    std::array<std::uint8_t, 64> seed;
    std::iota(seed.begin(), seed.end(), 0);
    const auto expected = native::keypair(seed).encapsulation_key();
    std::array<std::uint8_t, 32> d;
    std::copy_n(seed.begin(), d.size(), d.begin());

    std::vector<value_type> primary {expected.front() & 1};
    std::vector<value_type> auxiliary;
    constexpr std::size_t witness_size = 8'422'972;
    auxiliary.reserve(witness_size);
    builder_type witness(primary, auxiliary);
    const auto seed_wires = input_bytes(witness, d);
    const auto inputs = witness.num_variables();
    const auto assigned = kem::derive_public_key(witness, seed_wires);
    const auto key = read_bytes(witness, assigned);
    BOOST_REQUIRE(key == expected);
    BOOST_CHECK_EQUAL(sha256(key), "0b7934c83125c788995e2ba6bd761e33046b3e40571be53e023309a29f398cc9");

    row_checker sink {primary.size(),
                      inputs - primary.size(),
                      primary,
                      auxiliary,
                      {seed_wires.front().front(), variable_type {inputs + 2}, assigned[0][0], assigned.back().back()}};
    r1cs::circuit_builder<field_type, row_checker> constraints(sink);
    const auto output = kem::derive_public_key(constraints, seed_wires);
    BOOST_REQUIRE(output == assigned);
    BOOST_CHECK_EQUAL(sink.rows, 8'528'292U);
    BOOST_CHECK_EQUAL(auxiliary.size(), witness_size);
    BOOST_REQUIRE_EQUAL(sink.auxiliary_input_size, auxiliary.size());
    BOOST_REQUIRE(sink.pending.empty());
    sink.pending = {variable_type {1}};
    constraints.assert_equal(output[0][0], variable_type {1});
    BOOST_CHECK(sink.pending.empty());
}

BOOST_AUTO_TEST_CASE(encapsulate) {
    std::array<std::uint8_t, 64> seed;
    std::iota(seed.begin(), seed.end(), 0);
    const auto key = native::keypair(seed).encapsulation_key();
    std::array<std::uint8_t, 32> m;
    std::iota(m.begin(), m.end(), 128);
    const auto expected = native::encapsulate_with_randomness(key, m);
    BOOST_REQUIRE(expected);

    std::vector<value_type> primary {expected->capsule.front() & 1, expected->shared_secret.front() & 1};
    std::vector<value_type> auxiliary;
    constexpr std::size_t witness_size = 10'050'693;
    auxiliary.reserve(witness_size);
    builder_type witness(primary, auxiliary);
    const auto key_wires = input_bytes(witness, key);
    const auto message = input_bytes(witness, m);
    const auto inputs = witness.num_variables();
    const auto assigned = kem::encapsulate(witness, key_wires, message);
    const auto capsule = read_bytes(witness, assigned.capsule);
    const auto secret = read_bytes(witness, assigned.shared_secret);
    BOOST_REQUIRE(capsule == expected->capsule);
    BOOST_REQUIRE(secret == expected->shared_secret);
    BOOST_CHECK_EQUAL(sha256(capsule), "1f16e217ad23771f7f72522c602dcf10cd1e2eea2648e72d29c1255a3949c33e");
    std::string hex;
    boost::algorithm::hex_lower(secret, std::back_inserter(hex));
    BOOST_CHECK_EQUAL(hex, "ef91db44b6cd5b2c50f483481a3d6e2a08cc149764fcb8dc568851332da45ed9");

    row_checker sink {primary.size(),
                      inputs - primary.size(),
                      primary,
                      auxiliary,
                      {key_wires.back().back(), message.front().front(), variable_type {inputs + 2},
                       assigned.capsule[0][0], assigned.capsule.back().back(), assigned.shared_secret[0][0]}};
    r1cs::circuit_builder<field_type, row_checker> constraints(sink);
    const auto output = kem::encapsulate(constraints, key_wires, message);
    BOOST_REQUIRE(output == assigned);
    BOOST_CHECK_EQUAL(sink.rows, 10'179'565U);
    BOOST_CHECK_EQUAL(auxiliary.size(), witness_size);
    BOOST_REQUIRE_EQUAL(sink.auxiliary_input_size, auxiliary.size());
    BOOST_REQUIRE(sink.pending.empty());
    sink.pending = {variable_type {1}, variable_type {2}};
    constraints.assert_equal(output.capsule[0][0], variable_type {1});
    constraints.assert_equal(output.shared_secret[0][0], variable_type {2});
    BOOST_CHECK(sink.pending.empty());
}

BOOST_AUTO_TEST_CASE(rejects_bad_inputs_before_allocating_intermediates) {
    system_type system;
    system.auxiliary_input_size = 1;
    builder_type constraints(system);
    std::vector<value_type> auxiliary {0};
    builder_type witness({}, auxiliary);
    kem::public_key_type key {};
    std::array<byte_type, 32> seed {};
    std::array<byte_type, 840> draws {};
    const auto reject = [&](auto build) {
        BOOST_CHECK_THROW(build(constraints), std::invalid_argument);
        BOOST_CHECK_THROW(build(witness), std::invalid_argument);
        BOOST_CHECK_EQUAL(system.num_constraints(), 0U);
        BOOST_CHECK_EQUAL(system.num_variables(), 1U);
        BOOST_CHECK_EQUAL(auxiliary.size(), 1U);
    };
    // Index two could otherwise alias the first constant or intermediate.
    seed.back().back() = variable_type {2};
    reject([&](auto &builder) { kem::derive_public_key(builder, seed); });
    reject([&](auto &builder) { kem::encapsulate(builder, key, seed); });
    seed.back().back() = variable_type {1};
    key.back().back() = variable_type {2};
    reject([&](auto &builder) { kem::encapsulate(builder, key, seed); });
    key.back().back() = variable_type {1};
    reject([&](auto &builder) { kem::sample_ntt(builder, std::span {draws}.first(839)); });
    reject([&](auto &builder) { kem::sample_cbd(builder, std::span {draws}.first(129)); });
    draws.back().back() = variable_type {2};
    reject([&](auto &builder) { kem::sample_ntt(builder, draws); });

    auxiliary[0] = value_type {2};
    draws.back().back() = variable_type {1};
    BOOST_CHECK_THROW(kem::derive_public_key(witness, seed), std::invalid_argument);
    BOOST_CHECK_THROW(kem::encapsulate(witness, key, seed), std::invalid_argument);
    BOOST_CHECK_THROW(kem::sample_ntt(witness, draws), std::invalid_argument);
    BOOST_CHECK_EQUAL(auxiliary.size(), 1U);
}

namespace {
    using candidates = std::array<std::uint16_t, 560>;

    auto encode_draws(const candidates &values) {
        std::array<std::uint8_t, 840> bytes;
        for (std::size_t i = 0; i < values.size() / 2; ++i) {
            const auto first = values[2 * i], second = values[2 * i + 1];
            bytes[3 * i] = static_cast<std::uint8_t>(first);
            bytes[3 * i + 1] = static_cast<std::uint8_t>((first >> 8) | (second << 4));
            bytes[3 * i + 2] = static_cast<std::uint8_t>(second >> 4);
        }
        return bytes;
    }

    void check_sampler(const auto &bytes, auto sample, const auto &expected) {
        system_type system;
        builder_type constraints(system);
        const auto wires = input_bytes(constraints, bytes);
        const auto output = sample(constraints, wires);
        std::vector<value_type> auxiliary;
        builder_type witness({}, auxiliary);
        BOOST_REQUIRE(input_bytes(witness, bytes) == wires);
        BOOST_REQUIRE(sample(witness, wires) == output);
        BOOST_REQUIRE(system.is_valid());
        BOOST_REQUIRE(system.is_satisfied({}, auxiliary));
        for (std::size_t i = 0; i < output.size(); ++i) {
            BOOST_REQUIRE(witness.value(output[i]) == value_type {expected[i]});
        }
        auxiliary.at(output.back().index - 1) += value_type::one();
        BOOST_CHECK(!system.is_satisfied({}, auxiliary));
    }

    candidates last_draw() {
        candidates values;
        values.fill(4095);
        for (std::size_t i = 0; i < 255; ++i) {
            values[2 * i + 1] = static_cast<std::uint16_t>(i);
        }
        values.back() = 3328;
        return values;
    }
}    // namespace

BOOST_AUTO_TEST_CASE(sample_ntt_keeps_order_and_consumes_last_draw) {
    candidates mixed;
    for (std::size_t i = 0; i < mixed.size(); ++i) {
        mixed[i] = (i * 1439 + 123) % 4096;
    }
    mixed[0] = 3329;
    mixed[1] = 3328;
    mixed[2] = 0;
    for (const auto &values : {mixed, last_draw()}) {
        std::vector<std::uint16_t> expected;
        std::ranges::copy_if(values, std::back_inserter(expected), [](auto x) { return x < 3329; });
        BOOST_REQUIRE_GE(expected.size(), 256U);
        check_sampler(
            encode_draws(values), [](auto &builder, const auto &wires) { return kem::sample_ntt(builder, wires); },
            expected);
    }
}

BOOST_AUTO_TEST_CASE(sample_ntt_exhaustion_violates_count_equation) {
    auto values = last_draw();
    values.back() = 3329;
    system_type system;
    builder_type constraints(system);
    const auto wires = input_bytes(constraints, encode_draws(values));
    const auto output = kem::sample_ntt(constraints, wires);

    std::vector<value_type> exhausted;
    builder_type witness({}, exhausted);
    BOOST_REQUIRE(input_bytes(witness, encode_draws(values)) == wires);
    BOOST_CHECK_THROW(kem::sample_ntt(witness, wires), std::invalid_argument);
    BOOST_REQUIRE_EQUAL(exhausted.size(), wires.size() * 8);

    // Build a 255-survivor assignment independently of the early exit. Add a zero
    // candidate to either compact subtree and then to both. The right subtree
    // contributes only zeros, so subtracting the doubly padded assignment removes
    // both extra candidates without changing the merged coefficient equations.
    const auto padded = [&](bool first, bool last) {
        auto copy = values;
        if (first) {
            copy.front() = 0;
        }
        if (last) {
            copy.back() = 0;
        }
        std::vector<value_type> auxiliary;
        builder_type builder({}, auxiliary);
        BOOST_REQUIRE(input_bytes(builder, encode_draws(copy)) == wires);
        BOOST_REQUIRE(kem::sample_ntt(builder, wires) == output);
        BOOST_REQUIRE(system.is_satisfied({}, auxiliary));
        return auxiliary;
    };
    auto assignment = padded(true, false);
    const auto right = padded(false, true);
    const auto both = padded(true, true);
    for (std::size_t i = 0; i < assignment.size(); ++i) {
        assignment[i] += right[i] - both[i];
    }
    // The final nine wires encode slack 0, 0 and 1. Leave the slack at zero.
    std::ranges::fill(std::span {assignment}.last(9), value_type::zero());
    BOOST_REQUIRE(std::ranges::equal(exhausted, std::span {assignment}.first(exhausted.size())));
    for (const auto &row : std::span {system.constraints}.first(system.num_constraints() - 1)) {
        if (!row.is_satisfied({}, assignment)) {
            BOOST_FAIL("Unexpected failure before the sampler count equation");
        }
    }
    const auto &count = system.constraints.back();
    BOOST_CHECK(count.a.evaluate(assignment) == -value_type::one());
    BOOST_CHECK(count.b.evaluate(assignment).is_one());
    BOOST_CHECK(count.c.evaluate(assignment).is_zero());
    BOOST_CHECK(!system.is_satisfied({}, assignment));
}

BOOST_AUTO_TEST_CASE(sample_cbd_all_nibbles) {
    constexpr std::array<std::uint16_t, 16> residues {0, 1, 1, 2, 3328, 0, 0, 1, 3328, 0, 0, 1, 3327, 3328, 3328, 0};
    std::array<std::uint8_t, 128> bytes;
    std::array<std::uint16_t, 256> expected;
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        bytes[i] = static_cast<std::uint8_t>(i * 73 + 31);
        expected[2 * i] = residues[bytes[i] & 15];
        expected[2 * i + 1] = residues[bytes[i] >> 4];
    }
    check_sampler(bytes, [](auto &builder, const auto &wires) { return kem::sample_cbd(builder, wires); }, expected);
}

BOOST_AUTO_TEST_CASE(codec_all_canonical_coefficients) {
    system_type system;
    builder_type constraints(system);
    kem::polynomial_type input;
    for (auto &wire : input) {
        wire = variable_type {++system.auxiliary_input_size};
    }
    impl::codec circuit(constraints);
    const auto encoded = circuit.encode_public_key_polynomial(input);
    const auto compressed_u = circuit.compress<10>(input);
    const auto compressed_v = circuit.compress<4>(input);
    const auto decoded = circuit.decode_public_key_polynomial(encoded);
    BOOST_REQUIRE(system.is_valid());

    // Exercise every rounding boundary, including quotients that wrap to zero.
    for (std::size_t base = 0; base < 3329; base += input.size()) {
        impl::params::polynomial coefficients;
        std::vector<value_type> auxiliary;
        for (std::size_t i = 0; i < input.size(); ++i) {
            coefficients[i] = (base + i) % 3329;
            auxiliary.emplace_back(coefficients[i]);
        }
        builder_type witness({}, auxiliary);
        impl::codec codec(witness);
        BOOST_REQUIRE(codec.encode_public_key_polynomial(input) == encoded);
        BOOST_REQUIRE(codec.compress<10>(input) == compressed_u);
        BOOST_REQUIRE(codec.compress<4>(input) == compressed_v);
        BOOST_REQUIRE(codec.decode_public_key_polynomial(encoded) == decoded);
        BOOST_REQUIRE(system.is_satisfied({}, auxiliary));
        BOOST_CHECK(read_bytes(witness, encoded) == native_encoding<12>(coefficients));
        BOOST_CHECK(read_bytes(witness, compressed_u) == native_encoding<10>(coefficients));
        BOOST_CHECK(read_bytes(witness, compressed_v) == native_encoding<4>(coefficients));
        for (std::size_t i = 0; i < decoded.size(); ++i) {
            BOOST_CHECK(witness.value(decoded[i]) == value_type {coefficients[i]});
        }
        auto &bit = auxiliary.at(compressed_u[0][0].index - 1);
        bit = value_type::one() - bit;
        BOOST_CHECK(!system.is_satisfied({}, auxiliary));
    }
}

BOOST_AUTO_TEST_CASE(decode_message_reuses_public_private_and_constant_wires) {
    using field = nil::crypto3::algebra::fields::goldilocks;
    using scalar = field::value_type;
    using builder = r1cs::circuit_builder<field>;
    std::array<builder::byte_type, 32> message;
    message.fill(builder::byte_type {1, 2, 0, 2, 1, 0, 2, 0});
    nil::crypto3::zk::snark::r1cs_constraint_system<field> system;
    system.primary_input_size = system.auxiliary_input_size = 1;
    std::size_t observed = 0;
    builder constraints(system, [&](std::string_view name, const auto &) {
        if (name == "message") {
            ++observed;
        }
    });
    auto scoped = constraints.scoped("message");
    const auto output = impl::codec(scoped).decode_message(message);
    BOOST_CHECK_EQUAL(observed, 512U);
    std::vector<scalar> primary {1}, auxiliary {0};
    builder witness(primary, auxiliary);
    BOOST_REQUIRE(impl::codec(witness).decode_message(message) == output);
    BOOST_REQUIRE(system.is_valid());
    BOOST_REQUIRE(system.is_satisfied(primary, auxiliary));
    for (std::size_t i = 0; i < output.size(); ++i) {
        const auto index = message[i / 8][i % 8].index;
        BOOST_CHECK(witness.value(output[i]) == scalar {index == 2 ? 0 : 1665});
        if (index == 1) {
            auxiliary.at(output[i].index - 2) = scalar {3330};
        }
    }
    // Even matching all the corresponding scaled outputs cannot make 2 a bit.
    primary[0] = scalar {2};
    BOOST_CHECK(!system.is_satisfied(primary, auxiliary));
    auxiliary.resize(1);
    BOOST_CHECK_THROW(impl::codec(witness).decode_message(message), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(noncanonical_encapsulation_key) {
    system_type system;
    builder_type constraints(system);
    std::array<std::uint8_t, 384> bytes {};
    bytes[1] = 13;    // The first coefficient is 0xd00 = 3328.
    const auto input = input_bytes(constraints, bytes);
    const auto output = impl::codec(constraints).decode_public_key_polynomial(input);
    std::vector<value_type> auxiliary;
    builder_type witness({}, auxiliary);
    BOOST_REQUIRE(input_bytes(witness, bytes) == input);
    BOOST_REQUIRE(impl::codec(witness).decode_public_key_polynomial(input) == output);
    BOOST_REQUIRE(system.is_satisfied({}, auxiliary));
    // Supply a matching packed result for q. Only the canonicality equation now fails.
    auxiliary[0] = value_type::one();
    auxiliary.at(output[0].index - 1) = value_type {3329};
    BOOST_CHECK(!system.is_satisfied({}, auxiliary));

    for (const std::uint16_t invalid : {3329, 3584, 4095}) {
        std::array<std::uint8_t, 1184> key {};
        // Put the malformed value at the last coefficient of the third polynomial.
        key[1150] = static_cast<std::uint8_t>(invalid << 4);
        key[1151] = static_cast<std::uint8_t>(invalid >> 4);
        auxiliary.clear();
        const auto key_wires = input_bytes(witness, key);
        const auto m = input_bytes(witness, std::array<std::uint8_t, 32> {});
        BOOST_CHECK_THROW(kem::encapsulate(witness, key_wires, m), std::invalid_argument);
    }
}

BOOST_AUTO_TEST_CASE(ntt_and_products_match_native_polynomials) {
    system_type system;
    builder_type constraints(system);
    std::vector<value_type> auxiliary;
    kem::polynomial_type a, b;
    impl::params::polynomial left, right;
    for (std::size_t i = 0; i < left.size(); ++i) {
        left[i] = (i * i + 39 * i + 3328) % 3329;
        right[i] = (17 * i * i + 83 * i + 1701) % 3329;
        a[i] = variable_type {i + 1};
        b[i] = variable_type {left.size() + i + 1};
    }
    auxiliary.insert(auxiliary.end(), left.begin(), left.end());
    auxiliary.insert(auxiliary.end(), right.begin(), right.end());
    system.auxiliary_input_size = auxiliary.size();
    builder_type witness({}, auxiliary);
    auto bad = b;
    bad.back() = variable_type {auxiliary.size() + 1};
    BOOST_CHECK_THROW(impl::polynomial_arithmetic(constraints).add(a, bad), std::invalid_argument);
    BOOST_CHECK_THROW(impl::polynomial_arithmetic(witness).add(a, bad), std::invalid_argument);
    BOOST_CHECK_EQUAL(system.num_constraints(), 0U);
    BOOST_CHECK_EQUAL(auxiliary.size(), 512U);

    const auto operations = [&](auto &builder) {
        impl::polynomial_arithmetic poly(builder);
        const auto aa = poly.ntt(a);
        const auto bb = poly.ntt(b);
        const auto product = poly.multiply_ntts(aa, bb);
        const auto dot = poly.dot_ntts(std::array {aa, bb, aa}, std::array {bb, aa, bb});
        return std::array {aa, poly.inverse_ntt(aa), poly.add(a, b), poly.inverse_ntt(product), poly.inverse_ntt(dot)};
    };
    const auto output = operations(constraints);
    BOOST_REQUIRE(operations(witness) == output);
    BOOST_REQUIRE(system.is_valid());
    BOOST_REQUIRE(system.is_satisfied({}, auxiliary));
    auto aa = left;
    auto bb = right;
    impl::params::ntt(aa);
    impl::params::ntt(bb);
    impl::params::polynomial product {};
    impl::params::multiply_add_ntts(product, aa, bb);
    impl::params::inverse_ntt(product);
    for (std::size_t i = 0; i < left.size(); ++i) {
        BOOST_CHECK(witness.value(output[0][i]) == value_type {aa[i]});
        BOOST_CHECK(witness.value(output[1][i]) == value_type {left[i]});
        BOOST_CHECK(witness.value(output[2][i]) == value_type {(left[i] + right[i]) % 3329});
        BOOST_CHECK(witness.value(output[3][i]) == value_type {product[i]});
        BOOST_CHECK(witness.value(output[4][i]) == value_type {3 * product[i] % 3329});
    }
    auto &last = auxiliary.at(output.back().back().index - 1);
    last += value_type::one();
    BOOST_CHECK(!system.is_satisfied({}, auxiliary));
    last -= value_type::one();
    auxiliary[0] += value_type {3329};
    BOOST_CHECK(!system.is_satisfied({}, auxiliary));
    auxiliary.resize(512);
    auxiliary[0] = value_type {3329};
    BOOST_CHECK_THROW(impl::polynomial_arithmetic(witness).ntt(a), std::invalid_argument);
}

BOOST_AUTO_TEST_SUITE_END()
