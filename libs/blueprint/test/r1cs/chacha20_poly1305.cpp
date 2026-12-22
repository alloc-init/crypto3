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

#define BOOST_TEST_MODULE r1cs_chacha20_poly1305_test

#include <nil/blueprint/r1cs/components/aead/chacha20_poly1305.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <stdexcept>
#include <string_view>
#include <vector>

#include <boost/algorithm/hex.hpp>
#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/fields/alt_bn128/scalar_field.hpp>
#include <nil/crypto3/algebra/fields/bls12/scalar_field.hpp>

namespace {
    namespace r1cs = nil::blueprint::r1cs;
    using field_type = nil::crypto3::algebra::fields::bls12_scalar_field<381>;
    using builder_type = r1cs::circuit_builder<field_type>;
    using aead = r1cs::components::chacha20_poly1305<field_type>;
    using value_type = aead::value_type;
    using variable_type = aead::variable_type;
    using assignment = std::vector<value_type>;
    using system_type = nil::crypto3::zk::snark::r1cs_constraint_system<field_type>;

    // Independent Bitcoin functional suite vectors used by shielded_recipient_r1cs_tests.cpp.
    constexpr char zeros[] =
        "9f07e7be5551387a98ba977c732d080dcb0f29a048e3656912c6533e32ee7aed"
        "29b721769ce64e434e2fc635074fc42c9c5a5ea784e601ec";
    constexpr char ones[] =
        "d074acabe12df2255a215e4870e03f7bb921e06c4f1f8f7f080d1164197e1bc0"
        "0d46e9374e409edcd9ec8c58ac6c2c08200978cb1520dd22";

    template<typename Value = value_type, std::size_t N>
    std::vector<Value> bits(const char (&hex)[N]) {
        static_assert(N % 2 == 1);
        std::array<std::uint8_t, N / 2> bytes;
        boost::algorithm::unhex(hex, hex + N - 1, bytes.begin());
        std::vector<Value> result;
        for (auto byte : bytes) {
            for (std::size_t i = 0; i < 8; ++i) {
                result.emplace_back((byte >> i) & 1);
            }
        }
        return result;
    }

    struct recipient {
        static constexpr std::size_t input_bits = 8 * (32 + 32 + 40);
        static constexpr std::size_t output_bits = 8 * 56;
        system_type circuit;
        aead::key_type key;
        aead::aad_type aad;
        aead::plaintext_type plaintext;
        aead::packet_type packet;

        recipient() {
            circuit.primary_input_size = output_bits;
            const std::array<std::span<aead::byte_type>, 3> inputs {key, aad, plaintext};
            for (auto bytes : inputs) {
                for (auto &byte : bytes) {
                    for (auto &wire : byte) {
                        wire = variable_type {output_bits + ++circuit.auxiliary_input_size};
                    }
                }
            }
            packet = aead::generate_constraints(circuit, key, aad, plaintext);
        }

        void bind_packet() {
            builder_type builder(circuit);
            std::size_t index = 0;
            for (const auto &byte : packet) {
                for (auto wire : byte) {
                    builder.enforce(variable_type {0}, wire, variable_type {++index});
                }
            }
        }

        void assign(const assignment &primary, assignment &auxiliary) const {
            const auto assigned = aead::generate_witness(primary, auxiliary, key, aad, plaintext);
            BOOST_REQUIRE(assigned == packet);
            BOOST_REQUIRE_EQUAL(circuit.auxiliary_input_size, auxiliary.size());
        }
    };
}    // namespace

BOOST_AUTO_TEST_SUITE(r1cs_chacha20_poly1305_test_suite)

BOOST_FIXTURE_TEST_CASE(recipient_vectors_and_modified_packet, recipient) {
    // Unbound reference circuit with distinct input wires, including the final three unused high bits.
    BOOST_REQUIRE(circuit.is_valid());
    BOOST_REQUIRE_EQUAL(circuit.auxiliary_input_size, input_bits + 45575);
    BOOST_REQUIRE_EQUAL(circuit.num_constraints(), 47099);
    const variable_type zero {output_bits + input_bits + 1};
    BOOST_CHECK(circuit.constraints.front() ==
                (builder_type::constraint_type {zero, variable_type {0}, value_type::zero()}));
    for (std::size_t i = 0; i < input_bits; ++i) {
        const variable_type wire {output_bits + i + 1};
        BOOST_CHECK(circuit.constraints[i + 1] == (builder_type::constraint_type {wire, wire, wire}));
    }
    BOOST_CHECK_EQUAL(packet[0][0].index, 43683);
    BOOST_CHECK_EQUAL(packet[40][0].index, 46725);
    BOOST_CHECK_EQUAL(packet[55][7].index, circuit.num_variables() - 3);

    bind_packet();
    for (bool set : {false, true}) {
        auto primary = bits(set ? ones : zeros);
        assignment auxiliary(input_bits, value_type {set});
        assign(primary, auxiliary);
        BOOST_REQUIRE(circuit.is_satisfied(primary, auxiliary));
        for (auto pos : {0, 319, 320, 447}) {
            primary[pos] = value_type::one() - primary[pos];
            BOOST_CHECK(!circuit.is_satisfied(primary, auxiliary));
            primary[pos] = value_type::one() - primary[pos];
        }
    }
}

BOOST_FIXTURE_TEST_CASE(wallet_recovery_packet, recipient) {
    // shielded_wallet_recovery.json, output 0. HKDF recipient key, context digest and amount_le64 || note_seed.
    const auto inputs = bits(
        "6923fd915de6cb532e8d9cce812179ae9193c5355d8614a519984fec6636a767"
        "27de3ceedfc744acd43ab92a6a6c8ec7f50a22d510c89f3f1c1319077ea4d284"
        "ff2a010000000000202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f");
    const auto primary = bits(
        "9bce53ed7ab7ff55693d9cfc902331c1597e818109db13a4981b44c571645ee4"
        "5d2c50b9e5d68729fd737df4ecb7b18c67bbd44e42b395af");
    auto auxiliary = inputs;
    assign(primary, auxiliary);
    BOOST_REQUIRE(circuit.is_satisfied(primary, auxiliary));
    auxiliary.front() = value_type {2};
    BOOST_CHECK(!circuit.is_satisfied(primary, auxiliary));
    auxiliary.front() = inputs.front();

    // Before binding, check the fixed zero, ChaCha carry, ciphertext, Poly1305 quotient,
    // signed carry, canonical slack, tag bit and the high bit discarded by truncation.
    const auto ciphertext = packet.front().front().index - output_bits - 1;
    const auto poly = ciphertext + 320;
    const auto tag = packet[40][0].index - output_bits - 1;
    for (auto pos : {input_bits, input_bits + 33, ciphertext, poly, poly + 264, tag - 1, tag, auxiliary.size() - 1}) {
        BOOST_REQUIRE_LT(pos, auxiliary.size());
        auxiliary[pos] = value_type::one() - auxiliary[pos];
        BOOST_CHECK(!circuit.is_satisfied(primary, auxiliary));
        auxiliary[pos] = value_type::one() - auxiliary[pos];
    }

    bind_packet();
    BOOST_REQUIRE(circuit.is_satisfied(primary, auxiliary));
    // Recompute a complete witness with a changed key, associated data or plaintext.
    for (auto pos : {0, 256, 831}) {
        auxiliary = inputs;
        auxiliary[pos] = value_type::one() - auxiliary[pos];
        assign(primary, auxiliary);
        BOOST_CHECK(!circuit.is_satisfied(primary, auxiliary));
    }
}

BOOST_AUTO_TEST_CASE(streams_rows_on_a_live_builder) {
    using field = nil::crypto3::algebra::fields::alt_bn128_scalar_field<254>;
    using component = r1cs::components::chacha20_poly1305<field>;
    using scalar = component::value_type;

    // Mix public and private inputs, repeated wires and the constant one.
    const auto encrypt = [](auto &builder) {
        const auto x = builder.allocate_public([] { return scalar::one(); });
        const auto y = builder.allocate([] { return scalar::one(); });
        component::key_type key {};
        component::aad_type aad {};
        component::plaintext_type plaintext {};
        key[0][0] = x;
        key[31][7] = y;
        aad[31][7] = x;
        plaintext[39][7] = y;
        auto scope = builder.scoped("recipient");
        return component::encrypt(scope, key, aad, plaintext);
    };

    std::vector<scalar> primary, auxiliary;
    auto witness = r1cs::circuit_builder<field>::with_public_inputs(primary, auxiliary);
    const auto assigned = encrypt(witness);

    struct row_checker {
        const std::vector<scalar> &primary;
        const std::vector<scalar> &auxiliary;
        std::size_t primary_input_size = 0;
        std::size_t auxiliary_input_size = 0;
        bool satisfied = true;

        void add_constraint(const nil::crypto3::zk::snark::r1cs_constraint<field> &row) {
            satisfied = satisfied && row.is_satisfied(primary, auxiliary);
        }
    } circuit {primary, auxiliary};
    std::size_t observed = 0;
    r1cs::circuit_builder<field, row_checker> constraints(
        circuit, [&](std::string_view name, const auto &) { observed += name == "recipient"; });
    const auto packet = encrypt(constraints);
    BOOST_REQUIRE(packet == assigned);
    BOOST_CHECK_EQUAL(circuit.primary_input_size, primary.size());
    BOOST_CHECK_EQUAL(circuit.auxiliary_input_size, auxiliary.size());
    BOOST_CHECK_EQUAL(observed, 47099);
    const auto expected = bits<scalar>(ones);
    for (std::size_t i = 0; i < expected.size(); ++i) {
        constraints.assert_equal(packet[i / 8][i % 8], expected[i]);
    }
    BOOST_CHECK(circuit.satisfied);
}

BOOST_AUTO_TEST_CASE(rejects_invalid_inputs_before_allocation) {
    aead::key_type key {};
    aead::aad_type aad {};
    aead::plaintext_type plaintext {};
    system_type circuit;
    circuit.primary_input_size = 1;
    circuit.auxiliary_input_size = 1;
    assignment primary {0}, auxiliary {1};
    // The last input cannot alias the first intermediate.
    plaintext.back().back() = variable_type {3};
    BOOST_CHECK_THROW(aead::generate_constraints(circuit, key, aad, plaintext), std::invalid_argument);
    BOOST_CHECK_THROW(aead::generate_witness(primary, auxiliary, key, aad, plaintext), std::invalid_argument);
    BOOST_CHECK_EQUAL(circuit.num_constraints(), 0);
    BOOST_CHECK_EQUAL(circuit.auxiliary_input_size, 1);
    BOOST_CHECK_EQUAL(auxiliary.size(), 1);

    plaintext.back().back() = variable_type {2};
    aad.back().back() = variable_type {1};
    for (auto *bit : {&primary.front(), &auxiliary.front()}) {
        *bit = value_type {2};
        BOOST_CHECK_THROW(aead::generate_witness(primary, auxiliary, key, aad, plaintext), std::invalid_argument);
        BOOST_REQUIRE_EQUAL(auxiliary.size(), 1);
        *bit = value_type::one();
    }
    BOOST_CHECK_THROW(aead::generate_witness(auxiliary, auxiliary, key, aad, plaintext), std::invalid_argument);
    BOOST_CHECK_EQUAL(auxiliary.size(), 1);

    circuit.primary_input_size = std::numeric_limits<std::size_t>::max() - 2;
    BOOST_CHECK_THROW(aead::generate_constraints(circuit, key, aad, plaintext), std::length_error);
    BOOST_CHECK_EQUAL(circuit.num_constraints(), 0);
}

BOOST_AUTO_TEST_SUITE_END()
