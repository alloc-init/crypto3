//---------------------------------------------------------------------------//
// Copyright (c) 2024 Valeh Farzaliyev <estoniaa@nil.foundation>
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

#ifndef CRYPTO3_HASH_SHAKE_HPP
#define CRYPTO3_HASH_SHAKE_HPP

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>

#include <nil/crypto3/detail/pack.hpp>
#include <nil/crypto3/detail/static_digest.hpp>
#include <nil/crypto3/hash/accumulators/hash.hpp>
#include <nil/crypto3/hash/detail/keccak/keccak_functions.hpp>
#include <nil/crypto3/hash/detail/shake/shake_padding.hpp>
#include <nil/crypto3/hash/detail/sponge_construction.hpp>
#include <nil/crypto3/hash/detail/stream_processors/stream_processors_enum.hpp>

namespace nil {
    namespace crypto3 {
        namespace hashes {
            /*!
             * @brief FIPS 202 SHAKE for hash() and the hash accumulator.
             * @tparam SecurityBits 128 for SHAKE128 or 256 for SHAKE256.
             * @tparam DigestBits Number of output bits, in whole bytes. Use shake_xof for runtime lengths.
             * @ingroup hashes
             */
            template<std::size_t SecurityBits, std::size_t DigestBits>
            class shake {
                static_assert(SecurityBits == 128 || SecurityBits == 256);
                static_assert(DigestBits > 0 && DigestBits % 8 == 0);

            public:
                // The Keccak capacity is twice the security strength, independent of the output length.
                struct policy_type : detail::keccak_1600_functions<SecurityBits> {
                    static constexpr std::size_t digest_bits = DigestBits;
                    using digest_type = static_digest<digest_bits>;
                };

                static constexpr std::size_t word_bits = policy_type::word_bits;
                using word_type = typename policy_type::word_type;
                static constexpr std::size_t block_bits = policy_type::block_bits;
                static constexpr std::size_t block_words = policy_type::block_words;
                using block_type = typename policy_type::block_type;
                static constexpr std::size_t digest_bits = policy_type::digest_bits;
                using digest_type = typename policy_type::digest_type;

                struct construction {
                    using params_type = policy_type;
                    using type =
                        sponge_construction<params_type, policy_type, typename policy_type::iv_generator, policy_type,
                                            typename policy_type::impl_type, detail::shake_padder<policy_type>>;
                };

                static constexpr detail::stream_processor_type stream_processor = detail::stream_processor_type::block;
                using accumulator_tag = accumulators::tag::hash<shake<SecurityBits, DigestBits>>;
            };

            /*!
             * @brief Incremental SHAKE128 or SHAKE256 with byte-oriented input and output.
             *
             * Call absorb() with each input chunk, then squeeze() as often as needed. Each call
             * continues at the next unread byte, including when the previous call ended within a block.
             * The first nonempty squeeze finalizes the input. Empty reads have no effect.
             * @ingroup hashes
             */
            template<std::size_t SecurityBits>
            class shake_xof {
                using sponge_type = typename shake<SecurityBits, 2 * SecurityBits>::construction::type;
                using block_type = typename sponge_type::block_type;
                using endian_type = typename sponge_type::endian_type;
                static constexpr std::size_t word_bits = sponge_type::word_bits;

            public:
                static constexpr std::size_t rate_bytes = sponge_type::block_bits / 8;

                void absorb(std::span<const std::uint8_t> input) {
                    if (squeezing_) {
                        throw std::logic_error("Cannot absorb after squeezing SHAKE output");
                    }
                    while (!input.empty()) {
                        const std::size_t count = std::min(input.size(), rate_bytes - offset_);
                        std::copy_n(input.begin(), count, buffer_.begin() + offset_);
                        input = input.subspan(count);
                        offset_ += count;
                        if (offset_ == rate_bytes) {
                            sponge_.absorb(input_block());
                            offset_ = 0;
                        }
                    }
                }

                void squeeze(std::span<std::uint8_t> output) {
                    if (output.empty()) {
                        return;
                    }
                    if (!squeezing_) {
                        sponge_.absorb_with_padding(input_block(), offset_ * 8);
                        squeezing_ = true;
                        offset_ = rate_bytes;
                    }
                    while (!output.empty()) {
                        if (offset_ == rate_bytes) {
                            const auto block = sponge_.squeeze();
                            ::nil::crypto3::detail::pack_from<endian_type, word_bits, 8>(block.begin(), block.end(),
                                                                                         buffer_.begin());
                            offset_ = 0;
                        }
                        const std::size_t count = std::min(output.size(), rate_bytes - offset_);
                        std::copy_n(buffer_.begin() + offset_, count, output.begin());
                        output = output.subspan(count);
                        offset_ += count;
                    }
                }

            private:
                block_type input_block() const {
                    block_type block;
                    ::nil::crypto3::detail::pack_to<endian_type, 8, word_bits>(buffer_.begin(), buffer_.end(),
                                                                               block.begin());
                    return block;
                }

                sponge_type sponge_;
                std::array<std::uint8_t, rate_bytes> buffer_ {};
                std::size_t offset_ = 0;
                bool squeezing_ = false;
            };
        }    // namespace hashes
    }    // namespace crypto3
}    // namespace nil

#endif    // CRYPTO3_HASH_SHAKE_HPP
