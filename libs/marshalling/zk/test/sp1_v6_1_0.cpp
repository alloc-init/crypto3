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

#define BOOST_TEST_MODULE sp1_v6_1_0_test
#include <boost/test/unit_test.hpp>
#include <boost/algorithm/hex.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

#include <nil/crypto3/algebra/curves/params/wnaf/alt_bn128.hpp>
#include <nil/crypto3/marshalling/zk/types/r1cs_gg_ppzksnark/sp1_v6_1_0.hpp>
#include <nil/crypto3/zk/snark/systems/ppzksnark/r1cs_gg_ppzksnark.hpp>

namespace {
    using sp1 = nil::crypto3::marshalling::types::sp1_v6_1_0;
    using reduction = sp1::reduction;
    using curve = sp1::statement::curve_type;
    using native = nil::crypto3::zk::snark::r1cs_gg_ppzksnark<curve>;
    using bytes = std::vector<std::uint8_t>;

    bytes fixture(const char *name) {
        std::ifstream in(std::filesystem::path(SP1_V6_1_0_FIXTURES) / name, std::ios::binary);
        BOOST_REQUIRE_MESSAGE(in, name);
        return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
    }

    sp1::public_inputs_type inputs(const bytes &public_values) {
        const auto program = fixture("program-vkey.bin");
        sp1::word_type key;
        BOOST_REQUIRE_EQUAL(program.size(), key.size());
        std::copy(program.begin(), program.end(), key.begin());
        return sp1::make_public_inputs(key, sp1::sha256_public_values(public_values));
    }

    sp1::word_type word(const char (&hex)[65]) {
        sp1::word_type result;
        boost::algorithm::unhex(hex, hex + 64, result.begin());
        return result;
    }
}    // namespace

BOOST_AUTO_TEST_CASE(gnark_encodings_and_canonical_bounds) {
    const auto raw_key = fixture("groth16_vk.bin"), envelope = fixture("proof.bin");
    const auto key = sp1::read_verification_key(raw_key);
    BOOST_REQUIRE(key);
    BOOST_REQUIRE_EQUAL(key->gamma_ABC_g1.domain_size(), 5U);
    // The tagged Rust converter decodes gamma to the BN254 generator; the release's IC[0] has the smaller y.
    BOOST_CHECK(key->gamma_g2 == sp1::statement::g2_type::value_type::one());
    using base = curve::base_field_type;
    const auto expected_ic_y =
        base::integral_type("0x00a76f7e6e8a78d71649eb7e3132018885e2f57ccca64394738e746c63c9fa83b");
    BOOST_CHECK(key->gamma_ABC_g1.first.to_affine().Y == base::value_type(expected_ic_y));
    auto signed_key = raw_key;
    signed_key[224] ^= 0x40;
    signed_key[292] ^= 0x40;
    const auto opposite = sp1::read_verification_key(signed_key);
    BOOST_REQUIRE(opposite);
    BOOST_CHECK(opposite->delta_g2 == -key->delta_g2);
    BOOST_CHECK(opposite->gamma_ABC_g1.first == -key->gamma_ABC_g1.first);

    const auto body = std::span(envelope).subspan(100);
    const auto proof = sp1::read_body(body);
    BOOST_REQUIRE(proof);
    const auto b = proof->g_B.to_affine();
    BOOST_CHECK(b.X.data[1] == base::value_type(base::integral_type(
                                   "0x1e2181b67c55c678fc12507344c8090f73397ebf4bd24cebdd542a1cbdb14c78")));
    BOOST_CHECK(b.X.data[0] == base::value_type(base::integral_type(
                                   "0x281377e09628e0f89f0d84ebb7f290abfbc68ab00640eea43ce542f10e1319ed")));
    const auto encoded = sp1::write_body(*proof);
    BOOST_REQUIRE(encoded);
    BOOST_CHECK(std::ranges::equal(*encoded, body));

    BOOST_CHECK(!sp1::read_body(body.first(255)));
    BOOST_CHECK(!sp1::read_verification_key(std::span(raw_key).first(491)));
    for (auto offset : {0, 291, 491}) {
        auto invalid = raw_key;
        if (offset == 0) {
            invalid[0] &= 0x3f;
        } else {
            invalid[offset] ^= 1;
        }
        BOOST_CHECK(!sp1::read_verification_key(invalid));
    }
    for (const auto &[offset, length] : {std::pair {0, 64}, std::pair {64, 128}, std::pair {192, 64}}) {
        bytes zero_point(body.begin(), body.end());
        std::fill_n(zero_point.begin() + offset, length, 0);
        BOOST_CHECK(!sp1::read_body(zero_point));
    }
    const auto p = word("30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47");
    bytes noncanonical(body.begin(), body.end());
    std::copy(p.begin(), p.end(), noncanonical.begin() + 96);
    BOOST_CHECK(!sp1::read_body(noncanonical));
    auto words = inputs(fixture("public-values.bin"));
    words[4] = word("30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001");
    BOOST_CHECK(!sp1::read_public_inputs(words));
    --words[4].back();
    BOOST_CHECK(sp1::read_public_inputs(words));
    words[4][0] |= 0x80;
    BOOST_CHECK(!sp1::read_public_inputs(words));
}

BOOST_AUTO_TEST_CASE(published_sdk_proof_lifts_and_round_trips) {
    const auto raw_key = fixture("groth16_vk.bin");
    auto public_values = fixture("public-values.bin");
    auto words = inputs(public_values);
    const auto scalars = sp1::read_public_inputs(words);
    BOOST_REQUIRE(scalars);
    // From proof.sdk.json at the producer revision pinned alongside the fixture.
    constexpr const char *expected[] = {
        "277367438005376871317461019824808677081994908358909464437390914468460927212",
        "736745178987683121897936112162800201999473622813518105392988964313578853460", "0",
        "83960146348496814183195590144795274058764451818716359375255161226434597714", "0"};
    for (std::size_t i = 0; i < words.size(); ++i) {
        BOOST_CHECK((*scalars)[i] ==
                    curve::scalar_field_type::value_type(curve::scalar_field_type::integral_type(expected[i])));
    }

    const auto st = sp1::compile(raw_key, words);
    BOOST_REQUIRE(st);
    const sp1::selector_type selector {0x43, 0x88, 0xa2, 0x1c};
    BOOST_CHECK(st->selector() == selector && st->public_inputs() == words);
    const auto envelope = fixture("proof.bin");
    const auto proof = sp1::read_envelope(*st, envelope);
    const auto key = sp1::read_verification_key(raw_key);
    BOOST_REQUIRE(proof && key);
    BOOST_REQUIRE(native::verify(*key, *scalars, *proof));
    const auto &bqs = st->bqs();
    auto w = reduction::lift(bqs, *proof);
    const auto decoded = reduction::decode(bqs, w);
    BOOST_REQUIRE(decoded == *proof && w.front().is_one());
    const auto roundtrip = sp1::write_envelope(*st, decoded);
    BOOST_REQUIRE(roundtrip);
    BOOST_REQUIRE(std::ranges::equal(*roundtrip, envelope));

    // Every public row is checked on the external witness, including padding. Count the normalized coefficients.
    std::size_t rows_seen = 0;
    for (auto part : {reduction::proof_points, reduction::miller_lines, reduction::folded_loop,
                      reduction::pairing_target, reduction::padding}) {
        const auto &shape = bqs.stages()[part];
        std::uint64_t coefficients = 0;
        for (std::size_t i = 0; i < shape.batches; ++i) {
            const auto rows = bqs.batch(part, i);
            BOOST_REQUIRE(rows.is_satisfied(w));
            rows_seen += rows.num_constraints();
            coefficients += rows.num_stored_coefficients();
            if (part == reduction::miller_lines && i == 0) {
                const auto slot = bqs.layout().lines.tau.first;
                const auto saved = w[slot];
                w[slot] = reduction::fp::scalar_type::one() - saved;
                BOOST_CHECK(!rows.is_satisfied(w));
                w[slot] = saved;
            }
        }
        BOOST_TEST_MESSAGE("SP1 stage " << part << ": " << shape.unknowns << " bits, " << shape.rows << " rows, "
                                        << shape.widest_row << " widest, " << coefficients << " nonzero coefficients");
    }
    BOOST_CHECK_EQUAL(rows_seen, bqs.num_constraints());
    BOOST_CHECK_LE(bqs.max_products_per_constraint(), reduction::product_limit);
    BOOST_TEST_MESSAGE("SP1 full verifier: N=" << bqs.num_variables() << ", logical rows=" << bqs.logical_rows()
                                               << ", padded rows=" << rows_seen
                                               << ", widest=" << bqs.max_products_per_constraint());

    BOOST_CHECK(!sp1::read_envelope(*st, std::span(envelope).first(355)));
    for (auto offset : {0, 35, 67, 99, 131}) {
        auto damaged = envelope;
        damaged[offset] ^= 1;
        BOOST_CHECK(!sp1::read_envelope(*st, damaged));
    }
    auto wrong_root = words;
    wrong_root[3].back() ^= 1;
    BOOST_CHECK(!sp1::compile(raw_key, wrong_root));
    public_values.front() ^= 1;
    const auto different = inputs(public_values);
    const auto changed = sp1::compile(raw_key, different);
    BOOST_REQUIRE(changed);
    BOOST_CHECK(!native::verify(*key, sp1::read_public_inputs(different).value(), *proof));
    BOOST_CHECK_THROW(reduction::lift(changed->bqs(), *proof), std::invalid_argument);
    w.resize(changed->bqs().num_variables() + 1, reduction::fp::scalar_type::zero());
    BOOST_CHECK(!changed->bqs().batch(reduction::pairing_target, 0).is_satisfied(w));
}

BOOST_AUTO_TEST_CASE(changing_a_valid_affine_point_fails_the_pairing) {
    const auto raw_key = fixture("groth16_vk.bin");
    const auto words = inputs(fixture("public-values.bin"));
    const auto st = sp1::compile(raw_key, words);
    BOOST_REQUIRE(st);
    auto proof = sp1::read_envelope(*st, fixture("proof.bin"));
    BOOST_REQUIRE(proof);
    proof->g_A = -proof->g_A;
    const auto altered = sp1::write_envelope(*st, *proof);
    BOOST_REQUIRE(altered);
    BOOST_REQUIRE(sp1::read_envelope(*st, *altered) == proof);
    BOOST_CHECK(
        !native::verify(sp1::read_verification_key(raw_key).value(), sp1::read_public_inputs(words).value(), *proof));
    BOOST_CHECK_THROW(reduction::lift(st->bqs(), *proof), std::invalid_argument);
}
