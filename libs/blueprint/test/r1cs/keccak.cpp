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

#define BOOST_TEST_MODULE r1cs_keccak_test

#include <nil/blueprint/r1cs/components/hashes/keccak/keccak.hpp>

#include <boost/test/unit_test.hpp>
#include <boost/algorithm/hex.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <numeric>
#include <span>
#include <stdexcept>
#include <string_view>
#include <vector>

#include <nil/crypto3/algebra/fields/bls12/scalar_field.hpp>
#include <nil/crypto3/hash/shake.hpp>

namespace {
    namespace r1cs = nil::blueprint::r1cs;
    using field_type = nil::crypto3::algebra::fields::bls12_scalar_field<381>;
    using value_type = field_type::value_type;
    using gadget = r1cs::components::keccak<field_type>;
    using byte_type = gadget::byte_type;
    using variable_type = gadget::variable_type;
    using mode = gadget::mode;
    using system_type = nil::crypto3::zk::snark::r1cs_constraint_system<field_type>;

    template<std::size_t N>
    auto unhex(const char (&hex)[N]) {
        static_assert(N % 2 == 1);
        std::array<std::uint8_t, (N - 1) / 2> bytes;
        boost::algorithm::unhex(hex, hex + N - 1, bytes.begin());
        return bytes;
    }

    // Check each row against the witness as it is generated. Even the five-block SHAKE128
    // case needs memory only for the assignment and one row.
    struct row_checker {
        std::size_t primary_input_size;
        std::size_t auxiliary_input_size;
        std::span<const value_type> assignment;
        bool satisfied = true;

        void add_constraint(const nil::crypto3::zk::snark::r1cs_constraint<field_type> &row) {
            if (auxiliary_input_size > assignment.size() ||
                !row.is_satisfied({}, assignment.first(auxiliary_input_size))) {
                satisfied = false;
            }
        }
    };

    void check_vector(mode function, std::span<const std::uint8_t> message, std::span<const std::uint8_t> expected) {
        std::vector<byte_type> input(message.size());
        std::vector<value_type> witness;
        for (std::size_t i = 0; i < input.size(); ++i) {
            for (std::size_t j = 0; j < 8; ++j) {
                witness.emplace_back((message[i] >> j) & 1);
                input[i][j] = variable_type {witness.size()};
            }
        }

        const auto assigned = gadget::generate_witness({}, witness, function, input, expected.size());
        row_checker circuit {0, message.size() * 8, witness};
        const auto output = gadget::generate_constraints(circuit, function, input, expected.size());
        BOOST_REQUIRE(circuit.satisfied);
        BOOST_REQUIRE_EQUAL(circuit.auxiliary_input_size, witness.size());
        BOOST_REQUIRE(output == assigned);
        BOOST_REQUIRE_EQUAL(output.size(), expected.size());
        for (std::size_t i = 0; i < expected.size(); ++i) {
            for (std::size_t j = 0; j < 8; ++j) {
                const auto wire = output[i][j];
                const auto value = wire.index == 0 ? value_type::one() : witness.at(wire.index - 1);
                BOOST_REQUIRE_MESSAGE(value == value_type {(expected[i] >> j) & 1}, "byte " << i << ", bit " << j);
            }
        }
    }

    template<std::size_t SecurityBits>
    void check_shake(std::span<const std::uint8_t> message, std::size_t output_bytes) {
        nil::crypto3::hashes::shake_xof<SecurityBits> xof;
        std::vector<std::uint8_t> expected(output_bytes);
        xof.absorb(message);
        xof.squeeze(expected);
        check_vector(SecurityBits == 128 ? mode::shake128 : mode::shake256, message, expected);
    }
}    // namespace

BOOST_AUTO_TEST_SUITE(r1cs_keccak_test_suite)

BOOST_AUTO_TEST_CASE(known_answers) {
    // FIPS 202 examples for the empty message, 1600 bits of 0xa3 and the bytes of "abc".
    check_vector(mode::shake128, {}, unhex("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"));
    std::array<std::uint8_t, 200> message;
    message.fill(0xa3);
    check_vector(mode::shake256, message, unhex("cd8a920ed141aa0407a22d59288652e9d9f1a7ee0c1e7c1ca699424da84a904d"));

    const std::array<std::uint8_t, 3> abc {'a', 'b', 'c'};
    check_vector(mode::sha3_256, abc, unhex("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"));
    check_vector(mode::sha3_512, abc,
                 unhex("b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e"
                       "10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"));

    // hashlib.shake_128(b"abc").digest(176) crosses the 168-byte squeeze boundary.
    check_vector(mode::shake128, abc,
                 unhex("5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8"
                       "44c50af32acd3f2cdd066568706f509bc1bdde58295dae3f891a9a0fca578378"
                       "9a41f8611214ce612394df286a62d1a2252aa94db9c538956c717dc2bed4f232"
                       "a0294c857c730aa16067ac1062f1201fb0d377cfb9cde4c63599b27f3462bba4"
                       "a0ed296c801f9ff7f57302bb3076ee145f97a32ae68e76ab66c48d51675bd49a"
                       "cc29082f5647584e6aa01b3f5af05780"));
}

BOOST_AUTO_TEST_CASE(padding_and_rate_boundaries) {
    std::array<std::uint8_t, 168> message;
    std::iota(message.begin(), message.end(), 0);
    const std::span<const std::uint8_t> bytes(message);
    // hashlib.sha3_512 and hashlib.sha3_256 with one byte and zero bytes left in the rate block.
    check_vector(mode::sha3_512, bytes.first(71),
                 unhex("3ccc850d53a1287af7b4560b2ef0d43eb5d9a80d62a0e9cf1dbc040135921104"
                       "d4395168e90bfc871773ebb34bca1bd67056e1cc7dc7a48ff7c3167d389f117c"));
    check_vector(mode::sha3_256, bytes.first(136),
                 unhex("cf3ccff92480a29160c2d38317c430e14749bfee1788106957dfe73f8c4930e5"));
    check_shake<128>(bytes, 32);
    check_shake<256>(bytes.first(135), 137);
}

BOOST_AUTO_TEST_CASE(mlkem_sampling_lengths) {
    std::array<std::uint8_t, 34> message;
    std::iota(message.begin(), message.begin() + 32, 0);
    message[32] = 1;
    message[33] = 2;
    check_shake<128>(message, 840);
    message[32] = 3;
    check_shake<256>(std::span(message).first(33), 128);
}

BOOST_AUTO_TEST_CASE(composes_with_live_builder) {
    using builder_type = r1cs::circuit_builder<field_type>;
    const auto build = [](builder_type &builder) {
        // hashlib.shake_128(b"a").digest(1) is 0x85.
        byte_type expected;
        std::array<byte_type, 1> input;
        for (std::size_t i = 0; i < 8; ++i) {
            expected[i] = builder.allocate_public([i] { return value_type {(0x85 >> i) & 1}; });
        }
        for (std::size_t i = 0; i < 8; ++i) {
            input[0][i] = builder.allocate([i] { return value_type {('a' >> i) & 1}; });
        }
        auto scoped = builder.scoped("shake");
        const auto digest = gadget::hash(scoped, mode::shake128, input, 1);
        for (std::size_t i = 0; i < 8; ++i) {
            builder.assert_equal(digest.at(0)[i], expected[i]);
        }
        return digest;
    };

    system_type circuit;
    std::size_t hash_rows = 0;
    builder_type constraints(circuit, [&](std::string_view name, const auto &) {
        if (name == "shake") {
            ++hash_rows;
        }
    });
    const auto output = build(constraints);
    BOOST_REQUIRE_EQUAL(hash_rows + 8, circuit.num_constraints());
    std::vector<value_type> primary, auxiliary;
    auto witness = builder_type::with_public_inputs(primary, auxiliary);
    BOOST_REQUIRE(build(witness) == output);
    BOOST_REQUIRE(circuit.is_valid());
    BOOST_REQUIRE(circuit.is_satisfied(primary, auxiliary));
    primary[0] = value_type::zero();
    BOOST_CHECK(!circuit.is_satisfied(primary, auxiliary));
}

BOOST_AUTO_TEST_CASE(binds_inputs_intermediates_and_outputs) {
    // Reuse public, private and constant wires in the same byte.
    const std::array<byte_type, 1> input {byte_type {1, 2, 0, 2, 1, 0, 2, 2}};
    std::vector<value_type> primary {1};
    std::vector<value_type> witness {0};
    system_type circuit;
    circuit.primary_input_size = primary.size();
    circuit.auxiliary_input_size = witness.size();
    const auto output = gadget::generate_constraints(circuit, mode::sha3_256, input, 32);
    BOOST_REQUIRE(gadget::generate_witness(primary, witness, mode::sha3_256, input, 32) == output);
    BOOST_REQUIRE(circuit.is_valid());
    BOOST_REQUIRE(circuit.is_satisfied(primary, witness));

    auto flip = [](value_type &bit) { bit = value_type::one() - bit; };
    auto &out = witness.at(output.back().back().index - primary.size() - 1);
    flip(out);
    BOOST_CHECK(!circuit.is_satisfied(primary, witness));
    flip(out);
    flip(witness[1]);
    BOOST_CHECK(!circuit.is_satisfied(primary, witness));
    flip(witness[1]);
    primary[0] = 2;
    BOOST_CHECK(!circuit.is_satisfied(primary, witness));
    primary[0] = 1;

    // Keep the original digest fixed and rebuild the entire witness with the private bit changed.
    r1cs::circuit_builder<field_type> builder(circuit);
    for (const auto &byte : output) {
        for (const auto wire : byte) {
            builder.assert_equal(wire, witness.at(wire.index - primary.size() - 1));
        }
    }
    BOOST_REQUIRE(circuit.is_satisfied(primary, witness));
    witness.resize(1);
    flip(witness[0]);
    BOOST_REQUIRE(gadget::generate_witness(primary, witness, mode::sha3_256, input, 32) == output);
    BOOST_CHECK(!circuit.is_satisfied(primary, witness));
}

BOOST_AUTO_TEST_CASE(zero_output_still_constrains_input_bits) {
    system_type circuit;
    circuit.auxiliary_input_size = 1;
    std::vector<value_type> witness {1};
    std::array<byte_type, 1> input {};
    input[0].fill(variable_type {1});
    BOOST_CHECK(gadget::generate_constraints(circuit, mode::shake128, input, 0).empty());
    BOOST_CHECK(gadget::generate_witness({}, witness, mode::shake128, input, 0).empty());
    BOOST_CHECK(circuit.is_satisfied({}, witness));
    witness[0] = 2;
    BOOST_CHECK(!circuit.is_satisfied({}, witness));
    BOOST_CHECK_THROW(gadget::generate_witness({}, witness, mode::shake128, input, 0), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(rejects_overlapping_assignments_before_appending_witness) {
    const std::array<byte_type, 1> input {byte_type {1, 2, 3, 4, 5, 6, 7, 8}};
    std::vector<value_type> witness {0, 1, 0, 1, 0, 1};
    const auto original = witness;
    const auto primary = std::span(witness).subspan(2, 2);
    BOOST_CHECK_THROW(gadget::generate_witness(primary, witness, mode::sha3_256, input, 32), std::invalid_argument);
    BOOST_CHECK(witness == original);
}

BOOST_AUTO_TEST_CASE(rejects_invalid_parameters_and_unallocated_wires_before_emitting_rows) {
    std::array<byte_type, 137> input {};
    input[0][0] = variable_type {1};
    system_type circuit;
    circuit.auxiliary_input_size = 1;
    std::vector<value_type> witness {0};
    const auto reject = [&](mode function, std::size_t width) {
        BOOST_CHECK_THROW(gadget::generate_constraints(circuit, function, input, width), std::invalid_argument);
        BOOST_CHECK_THROW(gadget::generate_witness({}, witness, function, input, width), std::invalid_argument);
        BOOST_CHECK_EQUAL(circuit.num_constraints(), 0U);
        BOOST_CHECK_EQUAL(circuit.auxiliary_input_size, 1U);
        BOOST_CHECK_EQUAL(witness.size(), 1U);
    };
    reject(mode::sha3_256, 31);
    reject(mode::sha3_512, 65);
    reject(static_cast<mode>(42), 32);
    // This wire would alias a variable allocated by the first permutation.
    input.back().back() = variable_type {2};
    reject(mode::shake256, 32);
    // Invalid bits in a later block must be rejected before assigning the first permutation.
    witness.emplace_back(2);
    BOOST_CHECK_THROW(gadget::generate_witness({}, witness, mode::shake256, input, 32), std::invalid_argument);
    BOOST_CHECK_EQUAL(witness.size(), 2U);

    circuit.primary_input_size = std::numeric_limits<std::size_t>::max();
    BOOST_CHECK_THROW(gadget::generate_constraints(circuit, mode::shake128, {}, 1), std::length_error);
}

BOOST_AUTO_TEST_SUITE_END()
