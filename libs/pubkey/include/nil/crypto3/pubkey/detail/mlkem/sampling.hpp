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

#ifndef CRYPTO3_PUBKEY_DETAIL_MLKEM_SAMPLING_HPP
#define CRYPTO3_PUBKEY_DETAIL_MLKEM_SAMPLING_HPP

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <ranges>
#include <span>
#include <type_traits>

#include <nil/crypto3/detail/pack.hpp>
#include <nil/crypto3/hash/algorithm/hash.hpp>
#include <nil/crypto3/hash/sha3.hpp>
#include <nil/crypto3/hash/shake.hpp>
#include <nil/crypto3/pubkey/detail/mlkem/polynomial.hpp>

namespace nil::crypto3::pubkey::detail::mlkem {

    // FIPS 203, Section 3.3. Only use this on owned, inline storage.
    template<typename T>
    void erase(T &value) noexcept {
        static_assert(std::is_trivially_copyable_v<T> && !std::is_pointer_v<T> && !std::ranges::view<T>);
        volatile std::byte *bytes = std::as_writable_bytes(std::span {&value, 1}).data();
        for (std::size_t i = 0; i < sizeof(T); ++i) {
            bytes[i] = std::byte {};
        }
    }

    template<typename T>
    class [[nodiscard]] wipe_on_exit {
        T &value_;

    public:
        explicit wipe_on_exit(T &value) noexcept : value_(value) {
        }

        wipe_on_exit(const wipe_on_exit &) = delete;
        wipe_on_exit &operator=(const wipe_on_exit &) = delete;

        ~wipe_on_exit() {
            erase(value_);
        }
    };

    // FIPS 203, Section 4.1. G, PRF and J fit in one output rate block.
    // The generic padders copy input into vectors. Use the same Crypto3
    // sponges with fixed storage so all secret blocks can be erased.
    template<typename Hash, std::uint8_t domain, std::size_t tail_size>
        requires(tail_size != std::dynamic_extent)
    void hash_with_seed(seed_view seed, std::span<const std::uint8_t, tail_size> tail,
                        std::span<std::uint8_t, Hash::digest_bits / 8> output) {
        using sponge_type = typename Hash::construction::type;
        using endian_type = typename sponge_type::endian_type;
        constexpr std::size_t rate = Hash::block_bits / 8;
        constexpr std::size_t blocks = (seed_bytes + tail_size) / rate + 1;
        static_assert(Hash::digest_bits <= Hash::block_bits && Hash::digest_bits % Hash::word_bits == 0);

        std::array<std::uint8_t, blocks * rate> padded {};
        wipe_on_exit clear_padded(padded);
        std::copy(seed.begin(), seed.end(), padded.begin());
        std::copy(tail.begin(), tail.end(), padded.begin() + seed_bytes);
        padded[seed_bytes + tail_size] = domain;
        padded.back() |= 0x80;

        typename Hash::block_type block;
        wipe_on_exit clear_block(block);
        sponge_type sponge;
        wipe_on_exit clear_sponge(sponge);
        for (std::size_t i = 0; i < blocks; ++i) {
            const auto begin = padded.begin() + i * rate;
            ::nil::crypto3::detail::pack_to<endian_type, 8, Hash::word_bits>(begin, begin + rate, block.begin());
            sponge.absorb(block);
        }
        const auto first = sponge.state().begin();
        ::nil::crypto3::detail::pack_from<endian_type, Hash::word_bits, 8>(
            first, first + Hash::digest_bits / Hash::word_bits, output.begin());
    }

    inline void hash_h(public_key_view key, std::span<std::uint8_t, seed_bytes> output) {
        hash<hashes::sha3<256>>(key.begin(), key.end(), output.begin());
    }

    inline void hash_g(seed_view seed, std::uint8_t rank, std::span<std::uint8_t, 2 * seed_bytes> output) {
        hash_with_seed<hashes::sha3<512>, 0x06>(seed, std::span<const std::uint8_t, 1> {&rank, 1}, output);
    }

    inline void hash_g(seed_view message, seed_view key_hash, std::span<std::uint8_t, 2 * seed_bytes> output) {
        hash_with_seed<hashes::sha3<512>, 0x06>(message, key_hash, output);
    }

    // Algorithm 7. Rejection sampling depends only on the public matrix seed
    // and indices. Continue squeezing until all n coefficients are accepted.
    inline void sample_ntt(polynomial &f, seed_view rho, std::uint8_t row, std::uint8_t column) {
        hashes::shake_xof<128> xof;
        xof.absorb(rho);
        xof.absorb(std::array {column, row});
        std::size_t count = 0;
        while (count < n) {
            std::array<std::uint8_t, 3> bytes;
            xof.squeeze(bytes);
            const auto a = bytes[0] | ((bytes[1] & 15) << 8);
            const auto b = (bytes[1] >> 4) | (bytes[2] << 4);
            if (a < q) {
                f[count++] = static_cast<std::uint16_t>(a);
            }
            if (b < q && count < n) {
                f[count++] = static_cast<std::uint16_t>(b);
            }
        }
    }

    // Algorithm 8 with eta1 = eta2 = 2. Each PRF byte encodes two independent
    // differences of two-bit population counts, starting with its low nibble.
    inline void sample_noise(polynomial &f, seed_view seed, std::uint8_t nonce) {
        std::array<std::uint8_t, 128> bytes;
        wipe_on_exit clear_bytes(bytes);
        hash_with_seed<hashes::shake<256, 1024>, 0x1f>(seed, std::span<const std::uint8_t, 1> {&nonce, 1}, bytes);
        for (std::size_t i = 0; i < n; ++i) {
            const auto bits = std::uint32_t {bytes[i / 2]} >> (4 * (i % 2));
            const auto a = (bits & 1) + ((bits >> 1) & 1);
            const auto b = ((bits >> 2) & 1) + ((bits >> 3) & 1);
            f[i] = reduce_once(q + a - b);
        }
    }

}    // namespace nil::crypto3::pubkey::detail::mlkem

#endif    // CRYPTO3_PUBKEY_DETAIL_MLKEM_SAMPLING_HPP
