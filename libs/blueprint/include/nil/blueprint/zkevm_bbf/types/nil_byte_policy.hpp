#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <ranges>
#include <stdexcept>

#include <nil/crypto3/detail/static_digest.hpp>
#include <nil/crypto3/detail/stream_endian.hpp>

#include <nil/crypto3/algebra/fields/alt_bn128/scalar_field.hpp>

#include <nil/crypto3/hash/detail/poseidon1/poseidon1_policy.hpp>

namespace nil {
    namespace blueprint {
        namespace bbf {
            // Nil uses go-iden3-crypto v0.0.16 HashBytesX(msg, 16) and defines H(empty) = 0.
            // The byte length is external to this encoding. Trailing zeroes in a chunk are padding.
            struct nil_byte_policy {
                using field_type = crypto3::algebra::fields::alt_bn128_scalar_field<254>;
                using permutation_policy = crypto3::hashes::detail::poseidon1_policy<field_type, 128, 16>;
                static constexpr std::size_t rate = permutation_policy::rate;
                static constexpr std::size_t chunk_bytes = 31;

                using word_type = std::uint8_t;
                using block_type = std::array<word_type, chunk_bytes>;
                static constexpr std::size_t word_bits = 8;
                static constexpr std::size_t block_words = chunk_bytes;
                static constexpr std::size_t block_bits = block_words * word_bits;
                static constexpr std::size_t length_bits = 0;
                static constexpr std::size_t digest_bits = 256;
                using digest_type = crypto3::static_digest<digest_bits>;
                using digest_endian = crypto3::stream_endian::big_octet_big_bit;

                static constexpr std::size_t chunk_count(std::size_t bytes) {
                    return bytes / chunk_bytes + (bytes % chunk_bytes != 0);
                }

                static constexpr std::size_t frame_count(std::size_t bytes) {
                    const auto chunks = chunk_count(bytes);
                    // After the first frame one input lane carries the preceding digest.
                    if (chunks <= rate) {
                        return chunks != 0;
                    }
                    const auto extra = chunks - rate;
                    return 1 + (extra + rate - 2) / (rate - 1);
                }

                // Read only actual input bytes. Complete the last big-endian word with zeroes on the right.
                template<typename Number, typename Read>
                static Number pack(std::size_t count, Read read) {
                    Number value(0);
                    for (std::size_t i = 0; i < chunk_bytes; ++i) {
                        value *= 256;
                        if (i < count) {
                            value += read(i);
                        }
                    }
                    return value;
                }

                // Native and circuit callers supply the same permutation over different word types.
                template<typename Word>
                class frames {
                    std::array<Word, permutation_policy::state_words> state{};
                    std::size_t next = 1;

                public:
                    template<typename Pack, typename Permute>
                    void absorb(Pack pack_word, Permute permute) {
                        // Start another frame only when there is another input word. Lane zero
                        // is the fresh capacity, and the previous digest goes in lane one.
                        if (next == state.size()) {
                            permute(state);
                            const Word carry = state[0];
                            state.fill(Word(0));
                            state[1] = carry;
                            next = 2;
                        }
                        state[next++] = pack_word();
                    }

                    template<typename Permute>
                    Word finish(Permute permute) {
                        if (next > 1) {
                            permute(state);
                        }
                        return state[0];
                    }
                };

                static digest_type encode(const field_type::value_type &value) {
                    auto integer = value.to_integral();
                    digest_type encoded{};
                    for (auto &byte: std::views::reverse(encoded)) {
                        byte = static_cast<std::uint8_t>(integer & 0xff);
                        integer >>= 8;
                    }
                    return encoded;
                }

                template<typename Permutation>
                class construction;
            };

            // The standard block accumulator buffers any incomplete 31-byte chunk.
            template<typename Permutation>
            class nil_byte_policy::construction : public nil_byte_policy {
                using value = field_type::value_type;
                frames<value> frames_;

            public:
                void process_block(const block_type &block, std::size_t count = block_words) {
                    frames_.absorb(
                        [&] {
                            return value(
                                pack<field_type::integral_type>(count, [&](std::size_t i) { return block[i]; }));
                        },
                        Permutation::permute);
                }

                digest_type digest(const block_type &last, std::size_t total_bits) {
                    if (total_bits % word_bits != 0) {
                        throw std::invalid_argument("Poseidon byte input must contain whole bytes");
                    }
                    const auto remaining = total_bits % block_bits / word_bits;
                    if (remaining != 0) {
                        process_block(last, remaining);
                    }
                    return encode(frames_.finish(Permutation::permute));
                }
            };
        }
    }
} // namespace nil::blueprint::bbf
