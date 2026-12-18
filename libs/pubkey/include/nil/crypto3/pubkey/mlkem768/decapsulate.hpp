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

#ifndef CRYPTO3_PUBKEY_MLKEM768_DECAPSULATE_HPP
#define CRYPTO3_PUBKEY_MLKEM768_DECAPSULATE_HPP

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>

#include <nil/crypto3/hash/shake.hpp>
#include <nil/crypto3/pubkey/mlkem768/encapsulate.hpp>

namespace nil::crypto3::pubkey::detail::mlkem {

    inline constexpr std::size_t pke_secret_bytes = k * n * 12 / 8;
    inline constexpr std::size_t decapsulation_key_bytes = pke_secret_bytes + public_key_bytes + 2 * seed_bytes;
    using decapsulation_key_view = std::span<const std::uint8_t, decapsulation_key_bytes>;
    using capsule_view = std::span<const std::uint8_t, capsule_bytes>;

    // FIPS 203, Algorithm 15. Accumulate the dot product one pair of polynomials at a time.
    inline void pke_decrypt(std::span<const std::uint8_t, pke_secret_bytes> secret, capsule_view capsule,
                            std::span<std::uint8_t, seed_bytes> message) {
        constexpr std::size_t s_bytes = n * 12 / 8;
        constexpr std::size_t u_bytes = n * du / 8;
        polynomial product {};
        wipe_on_exit clear_product(product);
        polynomial s;
        wipe_on_exit clear_s(s);
        polynomial u;
        for (std::size_t i = 0; i < k; ++i) {
            (void)decode<12>(secret.subspan(i * s_bytes).first<s_bytes>(), s);
            (void)decode<du>(capsule.subspan(i * u_bytes).first<u_bytes>(), u);
            ntt(u);
            multiply_add_ntts(product, s, u);
        }
        inverse_ntt(product);

        polynomial v;
        (void)decode<dv>(capsule.last<n * dv / 8>(), v);
        for (std::size_t i = 0; i < n; ++i) {
            product[i] = reduce_once(v[i] + std::uint32_t {q} - product[i]);
        }
        encode<1>(product, message);
    }

    // Algorithm 18, steps 9-11. Compare the full capsule and overwrite the fallback
    // with the candidate secret only on an exact match.
    inline void select_shared_secret(capsule_view received, capsule_view expected, seed_view candidate,
                                     std::span<std::uint8_t, seed_bytes> fallback) noexcept {
        std::uint32_t difference = 0;
        wipe_on_exit clear_difference(difference);
        for (std::size_t i = 0; i < capsule_bytes; ++i) {
            difference |= static_cast<std::uint32_t>(received[i] ^ expected[i]);
        }

        // The difference is at most 255. Only zero underflows to an all-ones word.
        // Read the mask through volatile to keep both operands in the selection.
        volatile std::uint8_t mask = static_cast<std::uint8_t>((difference - 1U) >> 8);
        for (std::size_t i = 0; i < seed_bytes; ++i) {
            fallback[i] ^= static_cast<std::uint8_t>(mask & (candidate[i] ^ fallback[i]));
        }
        mask = 0;
    }

}    // namespace nil::crypto3::pubkey::detail::mlkem

namespace nil::crypto3::pubkey::mlkem768 {

    /*!
     * @brief Decapsulate a fixed-size ML-KEM-768 capsule with a reusable expanded key.
     *
     * An invalid embedded public key or hash throws std::invalid_argument before decryption.
     * Every capsule yields a 32-byte secret, including a fallback for implicit rejection.
     * Authenticate the encrypted payload before accepting it and clear the returned secret after use.
     * @ingroup pubkey_algorithms
     */
    [[nodiscard]] inline std::array<std::uint8_t, detail::mlkem::seed_bytes>
        decapsulate(detail::mlkem::decapsulation_key_view key, detail::mlkem::capsule_view capsule) {
        namespace m = detail::mlkem;
        // FIPS 203, Section 7.3. The key encodes dk_PKE || ek || H(ek) || z.
        const auto ek = key.subspan<m::pke_secret_bytes, m::public_key_bytes>();
        const auto h = key.subspan<m::pke_secret_bytes + m::public_key_bytes, m::seed_bytes>();
        const auto z = key.last<m::seed_bytes>();
        std::array<std::uint8_t, m::seed_bytes> key_hash;
        m::hash_h(ek, key_hash);
        m::polynomial_vector t;
        if (!std::ranges::equal(key_hash, h) || !m::decode_encapsulation_key(ek, t)) {
            throw std::invalid_argument("Invalid ML-KEM-768 decapsulation key");
        }

        // Algorithms 18 and 21. Always derive both secrets and re-encrypt the recovered message.
        std::array<std::uint8_t, m::seed_bytes> message;
        m::wipe_on_exit clear_message(message);
        m::pke_decrypt(key.first<m::pke_secret_bytes>(), capsule, message);
        std::array<std::uint8_t, 2 * m::seed_bytes> expanded;
        m::wipe_on_exit clear_expanded(expanded);
        m::hash_g(message, h, expanded);

        std::array<std::uint8_t, m::seed_bytes> secret;
        m::wipe_on_exit clear_secret(secret);
        // J(z || c) is the first 32 bytes of SHAKE256.
        m::hash_with_seed<hashes::shake<256, 256>, 0x1f>(z, capsule, secret);
        std::array<std::uint8_t, m::capsule_bytes> expected;
        m::wipe_on_exit clear_expected(expected);
        m::pke_encrypt(t, ek.last<m::seed_bytes>(), message, std::span {expanded}.last<m::seed_bytes>(), expected);
        m::select_shared_secret(capsule, expected, std::span {expanded}.first<m::seed_bytes>(), secret);
        // Copy into the caller's result before clearing the local buffer.
        return {secret};
    }

}    // namespace nil::crypto3::pubkey::mlkem768

#endif    // CRYPTO3_PUBKEY_MLKEM768_DECAPSULATE_HPP
