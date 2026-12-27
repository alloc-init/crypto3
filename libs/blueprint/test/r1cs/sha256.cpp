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

#define BOOST_TEST_MODULE r1cs_sha256_test

#include <nil/blueprint/r1cs/components/hashes/sha256/sha256.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <numeric>
#include <span>
#include <stdexcept>
#include <string_view>
#include <vector>

#include <boost/algorithm/hex.hpp>
#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/fields/bls12/scalar_field.hpp>

namespace {
    namespace r1cs = nil::blueprint::r1cs;
    using field_type = nil::crypto3::algebra::fields::bls12_scalar_field<381>;
    using builder_type = r1cs::circuit_builder<field_type>;
    using sha256 = r1cs::components::sha256<field_type>;
    using value_type = sha256::value_type;
    using variable_type = sha256::variable_type;
    using system_type = nil::crypto3::zk::snark::r1cs_constraint_system<field_type>;

    template<typename Circuit>
    void bind_digest(Circuit &circuit, const sha256::digest_type &digest, const char (&hex)[65]) {
        r1cs::circuit_builder<field_type, Circuit> builder(circuit);
        std::array<std::uint8_t, 32> expected;
        boost::algorithm::unhex(hex, hex + 64, expected.begin());
        for (std::size_t i = 0; i < digest.size(); ++i) {
            for (std::size_t j = 0; j < 8; ++j) {
                builder.assert_equal(digest[i][j], value_type {(expected[i] >> j) & 1});
            }
        }
    }

    // Stream the rows for the long commitment vector to keep memory proportional to the witness.
    struct row_checker {
        std::size_t primary_input_size = 0;
        std::size_t auxiliary_input_size;
        const std::vector<value_type> &auxiliary;
        bool satisfied = true;

        void add_constraint(const nil::crypto3::zk::snark::r1cs_constraint<field_type> &row) {
            satisfied = satisfied && row.is_satisfied({}, auxiliary);
        }
    };

    void check_vector(std::span<const std::uint8_t> prefix, std::span<const std::uint8_t> message,
                      const char (&hex)[65]) {
        std::vector<value_type> auxiliary;
        std::vector<sha256::byte_type> input(message.size());
        for (std::size_t i = 0; i < input.size(); ++i) {
            for (std::size_t j = 0; j < 8; ++j) {
                auxiliary.emplace_back((message[i] >> j) & 1);
                input[i][j] = variable_type {auxiliary.size()};
            }
        }
        row_checker circuit {0, auxiliary.size(), auxiliary};
        const auto assigned = sha256::generate_witness({}, auxiliary, prefix, input);
        const auto digest = sha256::generate_constraints(circuit, prefix, input);
        BOOST_REQUIRE(digest == assigned);
        BOOST_REQUIRE_EQUAL(circuit.auxiliary_input_size, auxiliary.size());
        bind_digest(circuit, digest, hex);
        BOOST_CHECK(circuit.satisfied);
    }
}    // namespace

BOOST_AUTO_TEST_SUITE(r1cs_sha256_test_suite)

BOOST_AUTO_TEST_CASE(padding_and_prefix_boundaries) {
    // SHA-256 of 00, 01, ..., n-1 with different splits between constant and private bytes.
    std::array<std::uint8_t, 65> data;
    std::iota(data.begin(), data.end(), 0);
    const std::span message(data);
    check_vector({}, {}, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    check_vector(message.first(3), message.subspan(3, 52),
                 "463eb28e72f82e0a96c0a4cc53690c571281131f672aa229e0d45ae59b598b59");
    check_vector({}, message.first(56), "da2ae4d6b36748f2a318f23e7ab1dfdf45acdc9d049bd80e59de82a60895f562");
    check_vector({}, message.first(64), "fdeab9acf3710362bd2658cdc9a29e8f9c757fcf9811603a8c447cd1d9151108");
    check_vector(message.first(64), message.last(1),
                 "4bfd2c8b6f1eec7a2afeb48b934ee4b2694182027e6d0fc075074f2fabb31781");
}

BOOST_AUTO_TEST_CASE(tagged_note_commitment) {
    // shielded-bitcoin TaggedHash("sbtc/commitment", address || amount_le64 || note_seed).
    constexpr char tag[] = "d22acdcf214d35f89fea0f61d439daf7eaf02cefe9e0bdf92060ce3d791825f0";
    std::array<std::uint8_t, 64> prefix;
    boost::algorithm::unhex(tag, tag + 64, prefix.begin());
    std::copy_n(prefix.begin(), 32, prefix.begin() + 32);

    std::array<std::uint8_t, 1184 + 8 + 32> note {};
    std::iota(note.begin(), note.begin() + 1184, 0);
    note[1184] = 0xe1;
    note[1185] = 0x10;
    std::iota(note.rbegin(), note.rbegin() + 32, 0);
    check_vector(prefix, note, "64d75de1f8c62f8b44c5eac5e91b30643c79fad5365a30c3be5c0e34db5160bd");
}

BOOST_AUTO_TEST_CASE(constant_input_preserves_zero_and_repeated_bit_rows) {
    // All input bits are wire zero (one). Only the explicit zero wire needs allocation.
    const std::array<sha256::byte_type, 1> input {};
    system_type circuit;
    builder_type constraints(circuit);
    const auto digest = sha256::hash(constraints, {}, input);
    BOOST_REQUIRE_EQUAL(circuit.auxiliary_input_size, 1);
    BOOST_REQUIRE_EQUAL(circuit.num_constraints(), 9);
    const variable_type one {0}, zero {1};
    BOOST_CHECK(circuit.constraints[0] == (builder_type::constraint_type {zero, one, value_type::zero()}));
    for (std::size_t i = 1; i < circuit.num_constraints(); ++i) {
        BOOST_CHECK(circuit.constraints[i] == (builder_type::constraint_type {one, one, one}));
    }

    std::vector<value_type> auxiliary;
    builder_type witness({}, auxiliary);
    BOOST_REQUIRE(sha256::hash(witness, {}, input) == digest);
    bind_digest(circuit, digest, "a8100ae6aa1940d0b663bb31cd466142ebbdbd5187131b92d93818987832eb89");
    BOOST_CHECK(circuit.is_satisfied({}, auxiliary));
}

BOOST_AUTO_TEST_CASE(composes_and_binds_digest_wires) {
    const auto double_hash = [](builder_type &builder, bool private_bit) {
        const auto x = builder.allocate_public([] { return value_type::one(); });
        const auto y = builder.allocate([&] { return value_type {private_bit}; });
        // 0xf6 when y is zero. Mix a public bit, a repeated private bit and constant ones.
        const std::array<sha256::byte_type, 1> input {{{y, x, 0, y, 0, 0, 0, 0}}};
        auto scope = builder.scoped("double_hash");
        const auto first = sha256::hash(scope, {}, input);
        const auto second = sha256::hash(scope, {}, first);
        return std::array {first, second};
    };

    system_type circuit;
    std::size_t observed = 0;
    builder_type constraints(circuit, [&](std::string_view name, const auto &) { observed += name == "double_hash"; });
    const auto [first, second] = double_hash(constraints, false);
    BOOST_REQUIRE_EQUAL(observed, circuit.num_constraints());
    BOOST_REQUIRE(circuit.is_valid());
    std::vector<value_type> primary, auxiliary;
    const auto assign = [&](bool private_bit) {
        primary.clear();
        auxiliary.clear();
        auto witness = builder_type::with_public_inputs(primary, auxiliary);
        const auto [inner, outer] = double_hash(witness, private_bit);
        BOOST_REQUIRE(inner == first);
        BOOST_REQUIRE(outer == second);
    };
    assign(false);
    BOOST_REQUIRE(circuit.is_satisfied(primary, auxiliary));

    // Check the input, the allocated zero, an intermediate digest bit and the final carry before binding.
    auxiliary[0] = value_type {2};
    BOOST_CHECK(!circuit.is_satisfied(primary, auxiliary));
    auxiliary[0] = value_type::zero();
    for (auto index : {std::size_t {1}, first[0][0].index - 2, second[31][7].index - 2, auxiliary.size() - 1}) {
        BOOST_REQUIRE_LT(index, auxiliary.size());
        auxiliary[index] = value_type::one() - auxiliary[index];
        BOOST_CHECK(!circuit.is_satisfied(primary, auxiliary));
        auxiliary[index] = value_type::one() - auxiliary[index];
    }

    bind_digest(circuit, second, "876c228717c99910f65db5e628f42cb9c269a4b961b74d7213d3809805966c33");
    BOOST_REQUIRE(circuit.is_satisfied(primary, auxiliary));
    assign(true);
    BOOST_CHECK(!circuit.is_satisfied(primary, auxiliary));
}

BOOST_AUTO_TEST_CASE(rejects_overlapping_assignments_before_allocation) {
    std::vector<value_type> auxiliary {1, 0, 1};
    const auto original = auxiliary;
    const auto primary = std::span<const value_type>(auxiliary).subspan(1, 1);
    std::array<sha256::byte_type, 1> input {};
    input[0][0] = variable_type {1};
    BOOST_CHECK_THROW(sha256::generate_witness(primary, auxiliary, {}, input), std::invalid_argument);
    BOOST_CHECK(auxiliary == original);
}

BOOST_AUTO_TEST_CASE(rejects_invalid_inputs_before_allocation) {
    system_type circuit;
    circuit.primary_input_size = 1;
    circuit.auxiliary_input_size = 1;
    std::vector<value_type> primary {0}, auxiliary {1};
    std::array<sha256::byte_type, 1> input {};
    input[0][7] = variable_type {3};
    BOOST_CHECK_THROW(sha256::generate_constraints(circuit, {}, input), std::invalid_argument);
    BOOST_CHECK_THROW(sha256::generate_witness(primary, auxiliary, {}, input), std::invalid_argument);
    BOOST_CHECK_EQUAL(circuit.num_constraints(), 0);
    BOOST_CHECK_EQUAL(circuit.auxiliary_input_size, 1);
    for (auto index : {1U, 2U}) {
        input[0][7] = variable_type {index};
        auto &bit = index == 1 ? primary[0] : auxiliary[0];
        bit = value_type {2};
        BOOST_CHECK_THROW(sha256::generate_witness(primary, auxiliary, {}, input), std::invalid_argument);
    }
    BOOST_CHECK_EQUAL(auxiliary.size(), 1);

    circuit.primary_input_size = std::numeric_limits<std::size_t>::max() - 2;
    BOOST_CHECK_THROW(sha256::generate_constraints(circuit, {}, {}), std::length_error);
    ++circuit.primary_input_size;
    BOOST_CHECK_THROW(sha256::generate_constraints(circuit, {}, {}), std::length_error);
    BOOST_CHECK_EQUAL(circuit.num_constraints(), 0);
}

BOOST_AUTO_TEST_SUITE_END()
