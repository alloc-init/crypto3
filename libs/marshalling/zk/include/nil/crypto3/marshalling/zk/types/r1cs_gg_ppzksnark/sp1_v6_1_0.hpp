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

#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <utility>
#include <vector>

#include <nil/crypto3/hash/algorithm/hash.hpp>
#include <nil/crypto3/hash/sha2.hpp>
#include <nil/crypto3/marshalling/algebra/types/curve_element.hpp>
#include <nil/crypto3/marshalling/algebra/types/detail/checked_field_element.hpp>
#include <nil/crypto3/zk/snark/reductions/groth16_to_bqs.hpp>

namespace nil::crypto3::marshalling::types {

    /** The SP1 v6.1.0 gnark Groth16 key, five public scalars and SDK proof envelope. */
    class sp1_v6_1_0 {
    public:
        using reduction = zk::snark::reductions::groth16_to_bqs;
        using statement = reduction::statement_type;
        using proof_type = reduction::proof_type;
        using byte_view = std::span<const std::uint8_t>;
        using word_type = std::array<std::uint8_t, 32>;
        using public_inputs_type = std::array<word_type, 5>;
        using selector_type = std::array<std::uint8_t, 4>;
        using body_type = std::array<std::uint8_t, 256>;
        using envelope_type = std::array<std::uint8_t, 356>;

        // VK_ROOT_BYTES from the release's verifier_vks.bin, packed by SP1's koalabears_to_bn254.
        static constexpr word_type recursion_root = {0x00, 0x2f, 0x85, 0x0e, 0xe9, 0x98, 0x97, 0x4d, 0x6c, 0xc0, 0x0e,
                                                     0x50, 0xcd, 0x08, 0x14, 0xb0, 0x98, 0xc0, 0x5b, 0xfa, 0xde, 0x46,
                                                     0x6d, 0x28, 0x57, 0x32, 0x40, 0xd0, 0x57, 0xf2, 0x53, 0x52};

        class compiled_statement {
            friend class sp1_v6_1_0;
            reduction::compiled_statement bqs_;
            public_inputs_type inputs_;
            selector_type selector_;

            compiled_statement(reduction::compiled_statement &&bqs, const public_inputs_type &inputs,
                               const selector_type &selector) :
                bqs_(std::move(bqs)), inputs_(inputs), selector_(selector) {
            }

        public:
            const reduction::compiled_statement &bqs() const {
                return bqs_;
            }
            const public_inputs_type &public_inputs() const {
                return inputs_;
            }
            const selector_type &selector() const {
                return selector_;
            }
        };

        // SP1 embeds either SHA-256 or BLAKE3 in Fr by clearing the digest's three high bits.
        static word_type mask_public_values_digest(word_type digest) {
            digest[0] &= 0x1f;
            return digest;
        }

        static word_type sha256_public_values(byte_view values) {
            return mask_public_values_digest(sha256(values));
        }

        // Choose the digest and nonce before compiling. Ordinary successful execution expects exit code zero.
        static public_inputs_type make_public_inputs(const word_type &program_key, const word_type &masked_digest,
                                                     const word_type &expected_exit = {}, const word_type &nonce = {}) {
            return {program_key, masked_digest, expected_exit, recursion_root, nonce};
        }

        // Read the exact five big-endian integers before field construction could reduce an out-of-range word.
        static std::optional<statement::primary_input_type> read_public_inputs(const public_inputs_type &words) {
            statement::primary_input_type scalars;
            scalars.reserve(words.size());
            for (const auto &word : words) {
                const auto value = read_field<reduction::fp::scalar_type>(word.begin());
                if (!value) {
                    return std::nullopt;
                }
                scalars.push_back(*value);
            }
            return scalars;
        }

        // The release key carries six IC points and two empty gnark commitment sections.
        static std::optional<statement::verification_key_type> read_verification_key(byte_view key) {
            constexpr std::array<std::uint8_t, 4> ic_count {0, 0, 0, 6};
            if (key.size() != 492 || !std::ranges::equal(key.subspan(288, 4), ic_count) ||
                std::ranges::any_of(key.last(8), [](auto b) { return b != 0; })) {
                return std::nullopt;
            }
            const auto alpha = read_compressed<g1>(key.subspan(0, 32));
            const auto beta = read_compressed<g2>(key.subspan(64, 64));
            const auto gamma = read_compressed<g2>(key.subspan(128, 64));
            const auto delta = read_compressed<g2>(key.subspan(224, 64));
            auto ic0 = read_compressed<g1>(key.subspan(292, 32));
            // Gnark also serializes beta and delta in G1. Validate their encodings on import.
            if (!alpha || !beta || !gamma || !delta || !ic0 || !read_compressed<g1>(key.subspan(32, 32)) ||
                !read_compressed<g1>(key.subspan(192, 32))) {
                return std::nullopt;
            }
            std::vector<g1::value_type> bases;
            for (std::size_t i = 1; i < ic_count.back(); ++i) {
                const auto point = read_compressed<g1>(key.subspan(292 + i * 32, 32));
                if (!point) {
                    return std::nullopt;
                }
                bases.push_back(*point);
            }
            // SP1 negates beta on import and again in its pairing equation. Use beta as encoded.
            const auto pairing = algebra::pair_reduced<statement::curve_type>(*alpha, *beta);
            if (!pairing) {
                return std::nullopt;
            }
            return statement::verification_key_type {*pairing, *gamma, *delta, {std::move(*ic0), std::move(bases)}};
        }

        // Compile one fixed wrapper statement using the finite-affine proof rule in the public BQS.
        static std::optional<compiled_statement> compile(byte_view raw_key, const public_inputs_type &words) {
            if (words[3] != recursion_root || (words[1][0] & 0xe0) != 0) {
                return std::nullopt;
            }
            const auto scalars = read_public_inputs(words);
            if (!scalars) {
                return std::nullopt;
            }
            const auto key = read_verification_key(raw_key);
            if (!key) {
                return std::nullopt;
            }
            auto bqs = reduction::compile(*key, *scalars, reduction::policy_type::finite_only);
            if (!bqs) {
                return std::nullopt;
            }
            selector_type selector;
            std::copy_n(sha256(raw_key).begin(), selector.size(), selector.begin());
            return compiled_statement {std::move(*bqs), words, selector};
        }

        // Gnark writes A.x, A.y, B.x.imag, B.x.real, B.y.imag, B.y.real, C.x, C.y.
        static std::optional<proof_type> read_body(byte_view body) {
            if (body.size() != body_type {}.size()) {
                return std::nullopt;
            }
            std::array<fq, 8> coordinates;
            for (std::size_t i = 0; i < coordinates.size(); ++i) {
                const auto value = read_field<fq>(body.subspan(i * 32).begin());
                if (!value) {
                    return std::nullopt;
                }
                coordinates[i] = *value;
            }
            const auto &[ax, ay, bx_im, bx_re, by_im, by_re, cx, cy] = coordinates;
            proof_type proof {{ax, ay}, {fq2(bx_re, bx_im), fq2(by_re, by_im)}, {cx, cy}};
            if (!valid_proof(proof)) {
                return std::nullopt;
            }
            return proof;
        }

        static std::optional<body_type> write_body(const proof_type &proof) {
            if (!valid_proof(proof)) {
                return std::nullopt;
            }
            const auto a = proof.g_A.to_affine(), c = proof.g_C.to_affine();
            const auto b = proof.g_B.to_affine();
            const std::array coordinates {a.X, a.Y, b.X.data[1], b.X.data[0], b.Y.data[1], b.Y.data[0], c.X, c.Y};
            body_type body;
            auto out = body.begin();
            for (const auto &v : coordinates) {
                if (field_element<type_base, fq>(v).write(out, 32) != nil::marshalling::status_type::success) {
                    return std::nullopt;
                }
            }
            return body;
        }

        // The envelope repeats the selector, expected exit code, release root and precommitted nonce.
        static std::optional<proof_type> read_envelope(const compiled_statement &st, byte_view envelope) {
            const auto header = envelope_header(st);
            if (envelope.size() != envelope_type {}.size() ||
                !std::ranges::equal(envelope.first(header.size()), header)) {
                return std::nullopt;
            }
            return read_body(envelope.subspan(header.size()));
        }

        static std::optional<envelope_type> write_envelope(const compiled_statement &st, const proof_type &proof) {
            const auto body = write_body(proof);
            if (!body) {
                return std::nullopt;
            }
            envelope_type envelope;
            const auto header = envelope_header(st);
            const auto out = std::copy(header.begin(), header.end(), envelope.begin());
            std::copy(body->begin(), body->end(), out);
            return envelope;
        }

    private:
        using type_base = nil::marshalling::field_type<nil::marshalling::option::big_endian>;
        using g1 = statement::g1_type;
        using g2 = statement::g2_type;
        using fq = g1::field_type::value_type;
        using fq2 = g2::field_type::value_type;

        static word_type sha256(byte_view bytes) {
            word_type digest;
            nil::crypto3::hash<hashes::sha2<256>>(bytes.begin(), bytes.end(), digest.begin());
            return digest;
        }

        template<typename Value, typename Iterator>
        static std::optional<Value> read_field(Iterator it) {
            detail::validated_field_element<type_base, Value> field;
            std::size_t size = 32;
            if (detail::read_marshaled_value(field, it, size,
                                             detail::canonical_field_element_encoding_validator<type_base, Value> {}) !=
                nil::marshalling::status_type::success) {
                return std::nullopt;
            }
            return field.value();
        }

        // Every compressed point in the release key is finite. Clearing gnark's compression flag leaves
        // Crypto3's sign bit in place. The checked reader verifies x, the selected root and G2 membership.
        template<typename Group>
        static std::optional<typename Group::value_type> read_compressed(byte_view bytes) {
            using codec = curve_element<type_base, Group>;
            std::array<std::uint8_t, codec::max_length()> encoded;
            if (bytes.size() != encoded.size() || (bytes.front() & 0x80) == 0) {
                return std::nullopt;
            }
            std::copy(bytes.begin(), bytes.end(), encoded.begin());
            encoded[0] &= 0x7f;
            codec point;
            auto it = encoded.begin();
            if (point.read(it, encoded.size()) != nil::marshalling::status_type::success) {
                return std::nullopt;
            }
            return point.value();
        }

        static bool valid_proof(const proof_type &proof) {
            return !proof.g_A.is_zero() && !proof.g_B.is_zero() && !proof.g_C.is_zero() && proof.is_well_formed() &&
                   algebra::curves::detail::subgroup_check(proof.g_B);
        }

        static std::array<std::uint8_t, 100> envelope_header(const compiled_statement &st) {
            std::array<std::uint8_t, 100> header;
            auto out = std::copy(st.selector_.begin(), st.selector_.end(), header.begin());
            for (std::size_t i = 2; i < st.inputs_.size(); ++i) {
                out = std::copy(st.inputs_[i].begin(), st.inputs_[i].end(), out);
            }
            return header;
        }
    };
}    // namespace nil::crypto3::marshalling::types
