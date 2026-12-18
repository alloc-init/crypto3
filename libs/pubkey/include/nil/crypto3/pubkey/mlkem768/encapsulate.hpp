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

#ifndef CRYPTO3_PUBKEY_MLKEM768_ENCAPSULATE_HPP
#define CRYPTO3_PUBKEY_MLKEM768_ENCAPSULATE_HPP

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <utility>

#include <boost/random/random_device.hpp>

#include <nil/crypto3/pubkey/detail/mlkem/codec.hpp>
#include <nil/crypto3/pubkey/detail/mlkem/sampling.hpp>

namespace nil::crypto3::pubkey::detail::mlkem {

    inline constexpr std::size_t capsule_bytes = n * (k * du + dv) / 8;

    // FIPS 203, Section 7.2. The final 32-byte matrix seed is unrestricted.
    [[nodiscard]] inline bool decode_encapsulation_key(public_key_view key, polynomial_vector &t) {
        constexpr std::size_t polynomial_bytes = n * 12 / 8;
        for (std::size_t i = 0; i < k; ++i) {
            if (!decode<12>(key.subspan(i * polynomial_bytes).first<polynomial_bytes>(), t[i])) {
                return false;
            }
        }
        return true;
    }

    // FIPS 203, Algorithm 14. The public key has already passed the modulus check.
    inline void pke_encrypt(const polynomial_vector &t, seed_view rho, seed_view message, seed_view coins,
                            std::span<std::uint8_t, capsule_bytes> capsule) {
        polynomial_vector y;
        wipe_on_exit clear_y(y);
        for (std::uint8_t i = 0; i < k; ++i) {
            sample_noise(y[i], coins, i);
            ntt(y[i]);
        }

        polynomial v {};
        wipe_on_exit clear_v(v);
        polynomial scratch;
        wipe_on_exit clear_scratch(scratch);
        constexpr std::size_t u_bytes = n * du / 8;
        for (std::uint8_t i = 0; i < k; ++i) {
            // The i-th row of A^T uses column i of A. Encode u[i] immediately.
            polynomial u {};
            wipe_on_exit clear_u(u);
            for (std::uint8_t j = 0; j < k; ++j) {
                sample_ntt(scratch, rho, j, i);
                multiply_add_ntts(u, scratch, y[j]);
            }
            inverse_ntt(u);
            sample_noise(scratch, coins, k + i);
            add(u, scratch);
            encode<du>(u, capsule.subspan(i * u_bytes).first<u_bytes>());
            multiply_add_ntts(v, t[i], y[i]);
        }

        inverse_ntt(v);
        sample_noise(scratch, coins, 2 * k);
        add(v, scratch);
        (void)decode<1>(message, scratch);
        add(v, scratch);
        encode<dv>(v, capsule.last<n * dv / 8>());
    }

}    // namespace nil::crypto3::pubkey::detail::mlkem

namespace nil::crypto3::pubkey::mlkem768 {

    /// Send the capsule to the recipient. The shared secret is cleared on move or destruction.
    struct encapsulation {
        std::array<std::uint8_t, detail::mlkem::capsule_bytes> capsule {};
        std::array<std::uint8_t, detail::mlkem::seed_bytes> shared_secret {};

        encapsulation() = default;
        encapsulation(const encapsulation &) = delete;
        encapsulation &operator=(const encapsulation &) = delete;

        encapsulation(encapsulation &&other) noexcept {
            *this = std::move(other);
        }

        encapsulation &operator=(encapsulation &&other) noexcept {
            if (this != &other) {
                capsule = other.capsule;
                shared_secret = other.shared_secret;
                detail::mlkem::erase(other.shared_secret);
            }
            return *this;
        }

        ~encapsulation() {
            detail::mlkem::erase(shared_secret);
        }
    };

}    // namespace nil::crypto3::pubkey::mlkem768

namespace nil::crypto3::pubkey::detail::mlkem {

    // FIPS 203, Algorithm 17. Split G(m || H(ek)) into the shared secret and encryption coins.
    inline std::optional<mlkem768::encapsulation> encapsulate_checked(public_key_view key, const polynomial_vector &t,
                                                                      seed_view message) {
        std::array<std::uint8_t, seed_bytes> key_hash;
        hash_h(key, key_hash);
        std::array<std::uint8_t, 2 * seed_bytes> expanded;
        wipe_on_exit clear_expanded(expanded);
        hash_g(message, key_hash, expanded);

        std::optional<mlkem768::encapsulation> result {std::in_place};
        pke_encrypt(t, key.last<seed_bytes>(), message, std::span {expanded}.last<seed_bytes>(), result->capsule);
        std::copy_n(expanded.begin(), seed_bytes, result->shared_secret.begin());
        return result;
    }

}    // namespace nil::crypto3::pubkey::detail::mlkem

namespace nil::crypto3::pubkey::mlkem768 {

    /*!
     * @brief Encapsulate with the exact 32 bytes of randomness required by a prover or test vector.
     *
     * For a proof, supply fresh cryptographically secure randomness on every call.
     * The caller must protect and erase these bytes. Returns nullopt for a noncanonical key.
     * @ingroup pubkey_algorithms
     */
    [[nodiscard]] inline std::optional<encapsulation> encapsulate_with_randomness(detail::mlkem::public_key_view key,
                                                                                  detail::mlkem::seed_view randomness) {
        detail::mlkem::polynomial_vector t;
        if (!detail::mlkem::decode_encapsulation_key(key, t)) {
            return std::nullopt;
        }
        return detail::mlkem::encapsulate_checked(key, t, randomness);
    }

    /*!
     * @brief ML-KEM-768 encapsulation with fresh randomness (FIPS 203, Algorithm 20).
     *
     * Returns nullopt for a noncanonical key. Random device errors propagate to the caller.
     * @ingroup pubkey_algorithms
     */
    [[nodiscard]] inline std::optional<encapsulation> encapsulate(detail::mlkem::public_key_view key) {
        detail::mlkem::polynomial_vector t;
        if (!detail::mlkem::decode_encapsulation_key(key, t)) {
            return std::nullopt;
        }

        boost::random::random_device source;
        std::array<std::uint8_t, detail::mlkem::seed_bytes> message;
        detail::mlkem::wipe_on_exit clear_message(message);
        using word_type = boost::random::random_device::result_type;
        static_assert(detail::mlkem::seed_bytes % sizeof(word_type) == 0);
        for (std::size_t i = 0; i < message.size(); i += sizeof(word_type)) {
            auto word = source();
            std::memcpy(message.data() + i, &word, sizeof(word));
            detail::mlkem::erase(word);
        }
        return detail::mlkem::encapsulate_checked(key, t, message);
    }

}    // namespace nil::crypto3::pubkey::mlkem768

#endif    // CRYPTO3_PUBKEY_MLKEM768_ENCAPSULATE_HPP
