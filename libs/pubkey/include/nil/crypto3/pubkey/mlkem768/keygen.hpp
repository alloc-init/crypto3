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

#ifndef CRYPTO3_PUBKEY_MLKEM768_KEYGEN_HPP
#define CRYPTO3_PUBKEY_MLKEM768_KEYGEN_HPP

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

#include <nil/crypto3/pubkey/detail/mlkem/codec.hpp>
#include <nil/crypto3/pubkey/detail/mlkem/sampling.hpp>

namespace nil::crypto3::pubkey::mlkem768 {

    /*!
     * @brief Deterministic ML-KEM-768 key expansion from the 64-byte seed d || z.
     *
     * Supply two independent, cryptographically random 32-byte values for a new key.
     * Reuse the same seed only to recover that key. The caller retains responsibility
     * for protecting and clearing the seed. The expanded key belongs to this object.
     * @ingroup pubkey_algorithms
     */
    class keypair {
        static constexpr std::size_t polynomial_bytes = detail::mlkem::n * 12 / 8;
        static constexpr std::size_t vector_bytes = detail::mlkem::k * polynomial_bytes;
        static constexpr std::size_t dk_bytes =
            vector_bytes + detail::mlkem::public_key_bytes + 2 * detail::mlkem::seed_bytes;

        std::array<std::uint8_t, dk_bytes> dk_;
        // A member guard also wipes a partially generated key if construction throws.
        detail::mlkem::wipe_on_exit<decltype(dk_)> clear_key_ {dk_};

        // FIPS 203, Algorithm 13. Write both K-PKE keys directly into the final encoding.
        static void generate_pke(detail::mlkem::seed_view d, std::span<std::uint8_t, vector_bytes> secret,
                                 std::span<std::uint8_t, detail::mlkem::public_key_bytes> ek) {
            namespace m = detail::mlkem;
            std::array<std::uint8_t, 2 * m::seed_bytes> expanded;
            m::wipe_on_exit clear_expanded(expanded);
            m::hash_g(d, m::k, expanded);
            const auto rho = std::span {expanded}.first<m::seed_bytes>();
            const auto sigma = std::span {expanded}.last<m::seed_bytes>();

            m::polynomial_vector s;
            m::wipe_on_exit clear_s(s);
            for (std::uint8_t i = 0; i < m::k; ++i) {
                m::sample_noise(s[i], sigma, i);
                m::ntt(s[i]);
                m::encode<12>(s[i], secret.subspan(i * polynomial_bytes).first<polynomial_bytes>());
            }

            // Accumulate t_hat = e_hat + A_hat * s_hat one row at a time.
            for (std::uint8_t i = 0; i < m::k; ++i) {
                m::polynomial t;
                m::wipe_on_exit clear_t(t);
                m::sample_noise(t, sigma, m::k + i);
                m::ntt(t);
                for (std::uint8_t j = 0; j < m::k; ++j) {
                    m::polynomial entry;
                    m::sample_ntt(entry, rho, i, j);
                    m::multiply_add_ntts(t, entry, s[j]);
                }
                m::encode<12>(t, ek.subspan(i * polynomial_bytes).first<polynomial_bytes>());
            }
            std::copy(rho.begin(), rho.end(), ek.begin() + vector_bytes);
        }

    public:
        // FIPS 203, Algorithm 16. The decapsulation key contains dk_PKE || ek || H(ek) || z.
        explicit keypair(std::span<const std::uint8_t, 2 * detail::mlkem::seed_bytes> seed) {
            namespace m = detail::mlkem;
            const auto dk = std::span {dk_};
            const auto ek = dk.subspan<vector_bytes, m::public_key_bytes>();
            generate_pke(seed.first<m::seed_bytes>(), dk.first<vector_bytes>(), ek);
            m::hash_h(ek, dk.subspan<vector_bytes + m::public_key_bytes, m::seed_bytes>());
            std::copy_n(seed.last<m::seed_bytes>().begin(), m::seed_bytes, dk.last<m::seed_bytes>().begin());
        }

        keypair(const keypair &) = delete;
        keypair &operator=(const keypair &) = delete;

        /// Export a standalone copy of the public encapsulation key.
        [[nodiscard]] std::array<std::uint8_t, detail::mlkem::public_key_bytes> encapsulation_key() const noexcept {
            std::array<std::uint8_t, detail::mlkem::public_key_bytes> ek;
            std::copy_n(dk_.begin() + vector_bytes, ek.size(), ek.begin());
            return ek;
        }

        /// Borrow the secret encoding for repeated use. The view expires with this keypair.
        [[nodiscard]] std::span<const std::uint8_t, dk_bytes> decapsulation_key() const & noexcept {
            return dk_;
        }
        std::span<const std::uint8_t, dk_bytes> decapsulation_key() const && = delete;
    };
}    // namespace nil::crypto3::pubkey::mlkem768

#endif    // CRYPTO3_PUBKEY_MLKEM768_KEYGEN_HPP
