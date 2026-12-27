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

#ifndef CRYPTO3_BLUEPRINT_R1CS_COMPONENTS_HKDF_SHA256_HPP
#define CRYPTO3_BLUEPRINT_R1CS_COMPONENTS_HKDF_SHA256_HPP

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <stdexcept>
#include <vector>

#include <nil/crypto3/hash/algorithm/hash.hpp>
#include <nil/crypto3/hash/sha2.hpp>
#include <nil/blueprint/r1cs/components/hashes/sha256/sha256.hpp>

namespace nil::blueprint::r1cs::components {

    /**
     * HMAC-SHA256 and the Extract and first Expand block of RFC 5869.
     * Instantiate once per transcript in each pass. Construction binds a single zero wire
     * shared by all constant bytes, pad bytes and Expand counters in that transcript.
     * Each SHA-256 call retains its own internal zero. Bytes use least significant bit first.
     * The builder and the input spans must remain valid while appending the witness.
     *
     * @code
     * nil::blueprint::r1cs::components::hkdf_sha256 kdf(builder);
     * auto prk = kdf.extract_constant(salt, ikm);
     * auto key = kdf.expand(prk, info);
     * auto tag = kdf.hmac(key, message);
     * @endcode
     */
    template<typename FieldType, typename ConstraintSystem = crypto3::zk::snark::r1cs_constraint_system<FieldType>>
    class hkdf_sha256 {
    public:
        using field_type = FieldType;
        using builder_type = circuit_builder<field_type, ConstraintSystem>;
        using value_type = typename builder_type::value_type;
        using variable_type = typename builder_type::variable_type;
        using byte_type = typename builder_type::byte_type;
        using digest_type = typename sha256<field_type>::digest_type;

        explicit hkdf_sha256(circuit_builder<FieldType, ConstraintSystem> &builder) :
            builder_(builder), zero_(builder.materialize(builder.fixed_bit(false, "zero"))) {
        }

        /** Reference a constant byte without adding wires or constraints. */
        byte_type constant(std::uint8_t value) const {
            byte_type byte;
            for (std::size_t j = 0; j < byte.size(); ++j) {
                byte[j] = (value >> j) & 1 ? variable_type {0} : zero_;
            }
            return byte;
        }

        /** HMAC over circuit bytes. Keys longer than one block are first hashed in the circuit. */
        digest_type hmac(std::span<const byte_type> key, std::span<const byte_type> message) {
            // A future message wire must not alias a complement or a wire in the long-key hash.
            validate(key);
            validate(message);
            if (key.size() > block_size) {
                const auto digest = sha256<field_type>::hash(builder_, {}, key);
                return mac(digest, message);
            }
            return mac(key, message);
        }

        /** Extract with a circuit-supplied salt, for example a digest of another transcript. */
        digest_type extract(std::span<const byte_type> salt, std::span<const byte_type> ikm) {
            return hmac(salt, ikm);
        }

        /** Extract with a binary constant salt. Empty salt and 32 zero bytes have the same pads. */
        digest_type extract_constant(std::span<const std::uint8_t> salt, std::span<const byte_type> ikm) {
            std::array<std::uint8_t, 32> digest;
            if (salt.size() > block_size) {
                if (salt.size() > std::numeric_limits<std::uint64_t>::max() / 8) {
                    throw std::length_error("HKDF salt too large");
                }
                crypto3::hash<crypto3::hashes::sha2<256>>(salt.begin(), salt.end(), digest.begin());
                salt = digest;
            }
            // Both pads are constant prefixes, so no key or pad bits need to be allocated.
            std::array<std::uint8_t, block_size> inner, outer;
            inner.fill(ipad);
            outer.fill(opad);
            for (std::size_t i = 0; i < salt.size(); ++i) {
                inner[i] ^= salt[i];
                outer[i] ^= salt[i];
            }
            const auto hashed = sha256<field_type>::hash(builder_, inner, ikm);
            return sha256<field_type>::hash(builder_, outer, hashed);
        }

        /** Return all 32 bytes of T(1) = HMAC(PRK, info || 0x01) with constant binary info. */
        digest_type expand(const digest_type &prk, std::span<const std::uint8_t> info) {
            std::vector<byte_type> message;
            message.reserve(info.size() + 1);
            for (auto byte : info) {
                message.push_back(constant(byte));
            }
            message.push_back(constant(1));
            return hmac(prk, message);
        }

        /** Return the same first block when info is supplied by the circuit. */
        digest_type expand_wires(const digest_type &prk, std::span<const byte_type> info) {
            std::vector<byte_type> message(info.begin(), info.end());
            message.push_back(constant(1));
            return hmac(prk, message);
        }

    private:
        static constexpr std::size_t block_size = 64;
        static constexpr std::uint8_t ipad = 0x36;
        static constexpr std::uint8_t opad = 0x5c;

        builder_type &builder_;
        variable_type zero_;

        void validate(std::span<const byte_type> bytes) const {
            for (const auto &byte : bytes) {
                for (auto bit : byte) {
                    builder_.validate_bit_input(bit);
                }
            }
        }

        variable_type complement(variable_type input) {
            if (input == zero_) {
                return variable_type {0};
            }
            if (input.index == 0) {
                return zero_;
            }
            using combination_type = typename builder_type::combination_type;
            const auto inverse = builder_.allocate([&] { return value_type::one() - builder_.value(input); });
            builder_.assert_equal(combination_type {input} + combination_type {inverse}, variable_type {0},
                                  "complement");
            return inverse;
        }

        digest_type mac(std::span<const byte_type> key, std::span<const byte_type> message) {
            std::vector<byte_type> inner(block_size, constant(ipad));
            std::array<byte_type, block_size + 32> outer;
            outer.fill(constant(opad));
            for (std::size_t i = 0; i < key.size(); ++i) {
                for (std::size_t j = 0; j < 8; ++j) {
                    // Share each complement across both pads. SHA-256 checks every pad bit
                    // for Booleanity, including bits used only in complemented form.
                    const auto bit = key[i][j];
                    const auto inverse = ((ipad | opad) >> j) & 1 ? complement(bit) : bit;
                    inner[i][j] = (ipad >> j) & 1 ? inverse : bit;
                    outer[i][j] = (opad >> j) & 1 ? inverse : bit;
                }
            }
            inner.insert(inner.end(), message.begin(), message.end());
            const auto hashed = sha256<field_type>::hash(builder_, {}, inner);
            std::ranges::copy(hashed, outer.begin() + block_size);
            return sha256<field_type>::hash(builder_, {}, outer);
        }
    };

}    // namespace nil::blueprint::r1cs::components

#endif    // CRYPTO3_BLUEPRINT_R1CS_COMPONENTS_HKDF_SHA256_HPP
