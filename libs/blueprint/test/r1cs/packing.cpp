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

#define BOOST_TEST_MODULE r1cs_packing_test

#include <nil/blueprint/r1cs/components/packing.hpp>

#include <boost/test/unit_test.hpp>

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <limits>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include <nil/crypto3/algebra/fields/bls12/scalar_field.hpp>

namespace {
    namespace r1cs = nil::blueprint::r1cs;
    using field_type = nil::crypto3::algebra::fields::bls12_scalar_field<381>;
    using system_type = nil::crypto3::zk::snark::r1cs_constraint_system<field_type>;
    using builder_type = r1cs::circuit_builder<field_type>;
    using packing = r1cs::components::packing<field_type>;
    using variable_type = packing::variable_type;
    using value_type = packing::value_type;

    void allocate(system_type &cs, std::span<variable_type> bits) {
        for (auto &bit : bits) {
            bit = variable_type {cs.primary_input_size + ++cs.auxiliary_input_size};
        }
    }

    void append_integer(std::vector<value_type> &witness, std::uint64_t integer, std::size_t width) {
        for (std::size_t i = 0; i < width; ++i) {
            witness.emplace_back(integer & 1);
            integer >>= 1;
        }
    }

    struct balance {
        std::uint64_t bound;
        system_type cs;
        std::array<packing::amount_type, 2> inputs, outputs;
        std::vector<variable_type> remainder;

        explicit balance(std::uint64_t bound) : bound(bound), remainder(std::bit_width(bound)) {
            for (auto &amount : inputs) {
                allocate(cs, amount);
            }
            for (auto &amount : outputs) {
                allocate(cs, amount);
            }
            allocate(cs, remainder);
        }

        void constrain() {
            packing::generate_balance_constraints(cs, inputs, outputs, remainder, bound);
        }

        std::vector<value_type> witness(std::uint64_t in0, std::uint64_t in1, std::uint64_t out0, std::uint64_t out1,
                                        std::uint64_t slack) const {
            std::vector<value_type> result;
            for (auto n : {in0, in1, out0, out1}) {
                append_integer(result, n, 64);
            }
            append_integer(result, slack, remainder.size());
            return result;
        }
    };
}    // namespace

BOOST_AUTO_TEST_SUITE(r1cs_packing_test_suite)

BOOST_AUTO_TEST_CASE(binds_two_big_endian_digest_limbs) {
    // SHA-256 of the empty message, including the top bit of the first 128-bit limb.
    constexpr std::array<std::uint8_t, 32> bytes {0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4,
                                                  0xc8, 0x99, 0x6f, 0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b,
                                                  0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55};
    system_type cs;
    cs.primary_input_size = 2;
    packing::digest_type digest;
    std::vector<value_type> primary(2, value_type::zero()), witness;
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        allocate(cs, digest[i]);
        auto &limb = primary[i / 16];
        limb = limb * value_type {256} + value_type {bytes[i]};
        append_integer(witness, bytes[i], 8);
    }
    packing::generate_packing_constraints(cs, digest, {1, 2});
    BOOST_REQUIRE(cs.is_valid());
    BOOST_REQUIRE_EQUAL(cs.num_constraints(), 258u);
    // Each limb's binding follows its own Boolean rows, least significant wire first.
    for (std::size_t limb = 0; limb < primary.size(); ++limb) {
        const auto first_row = limb * 129;
        for (std::size_t i = 0; i < 128; ++i) {
            const auto wire = digest[16 * limb + 15 - i / 8][i % 8];
            const builder_type::constraint_type boolean {wire, wire, wire};
            BOOST_CHECK(cs.constraints[first_row + i] == boolean);
        }
        const builder_type::combination_type output {variable_type {limb + 1}};
        BOOST_CHECK(cs.constraints[first_row + 128].c == output);
    }
    BOOST_REQUIRE(cs.is_satisfied(primary, witness));
    BOOST_CHECK(!cs.is_satisfied({primary[1], primary[0]}, witness));
    BOOST_CHECK(!cs.is_satisfied({primary[0], primary[1] + value_type::one()}, witness));

    // Replace the two low bits of 0x42 by (2, 0), preserving the weighted sum.
    auto malformed = witness;
    malformed[3 * 8] = 2;
    malformed[3 * 8 + 1] = 0;
    BOOST_CHECK(!cs.is_satisfied(primary, malformed));

    // A digest coming from a Boolean hash circuit needs just the two binding rows.
    cs.constraints.clear();
    packing::generate_packing_constraints(cs, digest, {1, 2}, packing::bit_checks::already_boolean);
    BOOST_CHECK_EQUAL(cs.num_constraints(), 2u);
    BOOST_REQUIRE(cs.is_satisfied(primary, witness));
    witness.back() = value_type::one() - witness.back();
    BOOST_CHECK(!cs.is_satisfied(primary, witness));
}

BOOST_AUTO_TEST_CASE(packs_repeated_wires_and_constant_ones) {
    system_type cs;
    cs.primary_input_size = 2;
    cs.auxiliary_input_size = 1;
    std::array<packing::byte_type, 4> bytes {};
    bytes[1].fill(variable_type {3});
    packing::generate_packing_constraints<2>(cs, bytes, {1, 2});
    BOOST_REQUIRE(cs.is_valid());
    BOOST_CHECK(cs.is_satisfied({0xff00, 0xffff}, {0}));
    BOOST_CHECK(!cs.is_satisfied({0xff00, 0xffff}, {1}));
    BOOST_CHECK(cs.is_satisfied({0xffff, 0xffff}, {1}));
}

BOOST_AUTO_TEST_CASE(binds_public_and_auxiliary_limbs_on_a_live_builder) {
    const auto circuit = [](builder_type &builder) {
        const auto high = builder.allocate_public([] { return value_type {0xff00}; });
        const auto low = builder.allocate([] { return value_type {0x00ff}; });
        const auto zero = builder.allocate([] { return value_type::zero(); });
        std::array<packing::byte_type, 4> bytes {};
        bytes[1].fill(zero);
        bytes[2].fill(zero);

        auto checked = builder.scoped("checked");
        packing::bind_limbs<2>(checked, bytes, {high, low});
        auto prechecked = builder.scoped("prechecked");
        packing::bind_limbs<2>(prechecked, bytes, {high, low}, packing::bit_checks::already_boolean);
    };

    system_type cs;
    std::vector<std::string> paths;
    builder_type constraints(cs, [&](std::string_view path, const auto &) { paths.emplace_back(path); });
    circuit(constraints);
    BOOST_REQUIRE(cs.is_valid());
    BOOST_CHECK_EQUAL(cs.num_variables(), 3u);
    BOOST_REQUIRE_EQUAL(paths.size(), 36u);
    BOOST_CHECK_EQUAL(paths[0], "checked/bit");
    BOOST_CHECK_EQUAL(paths[16], "checked/limb");
    BOOST_CHECK_EQUAL(paths[17], "checked/bit");
    BOOST_CHECK_EQUAL(paths[33], "checked/limb");
    BOOST_CHECK_EQUAL(paths[34], "prechecked/limb");
    BOOST_CHECK_EQUAL(paths[35], "prechecked/limb");
    BOOST_CHECK(cs.constraints[16] == cs.constraints[34]);
    BOOST_CHECK(cs.constraints[33] == cs.constraints[35]);

    std::vector<value_type> primary, auxiliary;
    auto witness = builder_type::with_public_inputs(primary, auxiliary);
    circuit(witness);
    BOOST_REQUIRE(cs.is_satisfied(primary, auxiliary));
    auxiliary[0] = 0;
    BOOST_CHECK(!cs.is_satisfied(primary, auxiliary));
}

BOOST_AUTO_TEST_CASE(rejects_invalid_packing_wires_before_emitting_rows) {
    system_type cs;
    cs.primary_input_size = 2;
    cs.auxiliary_input_size = 1;
    packing::digest_type digest {};
    builder_type builder(cs);
    BOOST_CHECK_THROW(packing::bind_limbs(builder, digest, {1, 0}), std::invalid_argument);
    BOOST_CHECK_THROW(packing::bind_limbs(builder, digest, {1, 4}), std::invalid_argument);
    BOOST_CHECK_THROW(packing::generate_packing_constraints(cs, digest, {1, 0}), std::invalid_argument);
    BOOST_CHECK_THROW(packing::generate_packing_constraints(cs, digest, {1, 3}), std::invalid_argument);
    digest.back().back() = variable_type {4};
    BOOST_CHECK_THROW(packing::generate_packing_constraints(cs, digest, {1, 2}), std::invalid_argument);
    BOOST_CHECK_THROW(packing::bind_limbs(builder, digest, {1, 2}, packing::bit_checks::already_boolean),
                      std::invalid_argument);
    std::vector<value_type> primary(2, value_type::zero()), auxiliary {2};
    builder_type witness(primary, auxiliary);
    digest.back().back() = variable_type {3};
    BOOST_CHECK_THROW(packing::bind_limbs(witness, digest, {1, 2}), std::invalid_argument);
    BOOST_CHECK_THROW(packing::bind_limbs(witness, digest, {1, 2}, packing::bit_checks::already_boolean),
                      std::invalid_argument);
    cs.auxiliary_input_size = std::numeric_limits<std::size_t>::max() - 2;
    BOOST_CHECK_THROW(packing::generate_packing_constraints(cs, digest, {1, 2}), std::invalid_argument);
    BOOST_CHECK_EQUAL(cs.num_constraints(), 0u);
}

BOOST_AUTO_TEST_CASE(enforces_balance_and_inclusive_bound) {
    constexpr std::uint64_t limit = 21'000'000ULL * 100'000'000;
    balance b(limit);
    b.constrain();
    BOOST_REQUIRE(b.cs.is_valid());
    BOOST_CHECK_EQUAL(b.cs.num_constraints(), 4 * 64 + std::bit_width(limit) + 2);
    BOOST_CHECK(b.cs.is_satisfied({}, b.witness(0, 0, 0, 0, limit)));
    BOOST_CHECK(b.cs.is_satisfied({}, b.witness(1, limit - 1, limit, 0, 0)));
    BOOST_CHECK(b.cs.is_satisfied({}, b.witness(75, 25, 60, 40, limit - 100)));
    BOOST_CHECK(!b.cs.is_satisfied({}, b.witness(75, 25, 60, 41, limit - 100)));
    BOOST_CHECK(!b.cs.is_satisfied({}, b.witness(75, 25, 60, 40, limit - 99)));
    BOOST_CHECK(!b.cs.is_satisfied({}, b.witness(limit, 1, limit, 1, 0)));
}

BOOST_AUTO_TEST_CASE(balance_uses_existing_wires_in_both_builder_passes) {
    balance b(7);
    const auto circuit = [&](builder_type &builder) {
        auto scope = builder.scoped("transfer");
        packing::assert_balance(scope, b.inputs, b.outputs, b.remainder, b.bound);
    };

    std::vector<std::string> paths;
    builder_type constraints(b.cs, [&](std::string_view path, const auto &) { paths.emplace_back(path); });
    const auto count = constraints.num_variables();
    circuit(constraints);
    BOOST_CHECK_EQUAL(constraints.num_variables(), count);
    BOOST_REQUIRE_EQUAL(paths.size(), 4 * 64 + 2 + b.remainder.size());
    BOOST_CHECK_EQUAL(paths[4 * 64], "transfer/balance");
    BOOST_CHECK_EQUAL(paths[4 * 64 + 1], "transfer/bit");
    BOOST_CHECK_EQUAL(paths.back(), "transfer/bound");

    auto auxiliary = b.witness(1, 2, 0, 3, 4);
    builder_type witness({}, auxiliary);
    circuit(witness);
    BOOST_REQUIRE(b.cs.is_satisfied({}, auxiliary));
    auxiliary.back() = 2;
    BOOST_CHECK_THROW(circuit(witness), std::invalid_argument);
    BOOST_CHECK_EQUAL(auxiliary.size(), count);
}

BOOST_AUTO_TEST_CASE(handles_zero_and_full_width_bounds_without_wraparound) {
    balance zero(0);
    zero.constrain();
    BOOST_REQUIRE(zero.remainder.empty());
    BOOST_CHECK(zero.cs.is_satisfied({}, zero.witness(0, 0, 0, 0, 0)));
    BOOST_CHECK(!zero.cs.is_satisfied({}, zero.witness(0, 1, 1, 0, 0)));

    constexpr auto max = std::numeric_limits<std::uint64_t>::max();
    balance b(max);
    b.constrain();
    BOOST_CHECK(b.cs.is_satisfied({}, b.witness(max, 0, 1, max - 1, 0)));
    BOOST_CHECK(b.cs.is_satisfied({}, b.witness(0, 0, 0, 0, max)));
    BOOST_CHECK(!b.cs.is_satisfied({}, b.witness(max, 1, 0, 0, max)));
    BOOST_CHECK(!b.cs.is_satisfied({}, b.witness(0, 0, max, 1, max)));
    BOOST_CHECK(!b.cs.is_satisfied({}, b.witness(max, 1, max, 1, max)));
}

BOOST_AUTO_TEST_CASE(balances_different_counts_with_shared_wires) {
    system_type cs;
    cs.primary_input_size = 1;
    cs.auxiliary_input_size = 1;
    // For (x1, x2) = (1, 0) the input is 2 and both outputs are 1.
    std::array<packing::amount_type, 1> inputs;
    std::array<packing::amount_type, 2> outputs;
    inputs[0].fill(variable_type {2});
    inputs[0][1] = variable_type {1};
    for (auto &output : outputs) {
        output.fill(variable_type {2});
        output[0] = variable_type {1};
    }
    const std::array<variable_type, 2> remainder {2, 2};
    packing::generate_balance_constraints(cs, inputs, outputs, remainder, 2);
    BOOST_REQUIRE(cs.is_valid());
    BOOST_CHECK(cs.is_satisfied({1}, {0}));
    BOOST_CHECK(!cs.is_satisfied({0}, {0}));
}

BOOST_AUTO_TEST_CASE(rejects_non_boolean_amounts_and_remainder_even_with_correct_sums) {
    balance b(4);
    b.constrain();
    const auto witness = b.witness(2, 0, 2, 0, 2);
    BOOST_REQUIRE(b.cs.is_satisfied({}, witness));
    for (auto start : {b.inputs[0][0], b.outputs[0][0], b.remainder[0]}) {
        auto malformed = witness;
        malformed[start.index - 1] = 2;
        malformed[start.index] = 0;
        BOOST_CHECK(!b.cs.is_satisfied({}, malformed));
    }
}

BOOST_AUTO_TEST_CASE(rejects_invalid_balance_inputs_before_emitting_rows) {
    balance b(7);
    BOOST_CHECK_THROW(packing::generate_balance_constraints(b.cs, {}, b.outputs, b.remainder, b.bound),
                      std::invalid_argument);
    BOOST_CHECK_THROW(packing::generate_balance_constraints(b.cs, b.inputs, {}, b.remainder, b.bound),
                      std::invalid_argument);
    for (auto *wire : {&b.inputs.back().back(), &b.outputs.back().back(), &b.remainder.back()}) {
        auto saved = *wire;
        *wire = variable_type {0};
        BOOST_CHECK_THROW(b.constrain(), std::invalid_argument);
        *wire = variable_type {b.cs.num_variables() + 1};
        BOOST_CHECK_THROW(b.constrain(), std::invalid_argument);
        *wire = saved;
    }
    b.bound = 3;
    BOOST_CHECK_THROW(b.constrain(), std::invalid_argument);
    b.bound = 8;
    BOOST_CHECK_THROW(b.constrain(), std::invalid_argument);
    BOOST_CHECK_EQUAL(b.cs.num_constraints(), 0u);
}

BOOST_AUTO_TEST_SUITE_END()
