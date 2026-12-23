#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

#include <nil/crypto3/algebra/fields/alt_bn128/scalar_field.hpp>
#include <nil/crypto3/hash/detail/poseidon1/poseidon1_round_functions.hpp>

namespace nil::blueprint::bbf::nil_poseidon {
    using field_type = crypto3::algebra::fields::alt_bn128_scalar_field<254>;
    using word_type = field_type::value_type;
    using policy = crypto3::hashes::detail::base_poseidon1_policy<field_type, 128, 16, 1, 5, 8, 68, 254>;
    using round_functions = crypto3::hashes::detail::poseidon1_round_functions<policy>;
    inline constexpr std::size_t rate = policy::rate;
    inline constexpr std::size_t width = policy::state_words;
    inline constexpr std::size_t chunk_bytes = 31;
    inline constexpr std::size_t rounds = policy::full_rounds + policy::part_rounds;

    constexpr bool is_full_round(std::size_t round) {
        return round < policy::half_full_rounds || round >= rounds - policy::half_full_rounds;
    }

    namespace detail {
        // Grain self-shrinking generator used by the original Poseidon parameter script.
        // Generate the width-17 parameters once, in the same bit order as circomlib/iden3.
        class grain {
            std::array<unsigned, 80> state {};
            std::size_t head = 0;

            unsigned step() {
                const auto bit_at = [&](std::size_t i) { return state[(head + i) % state.size()]; };
                const unsigned bit = bit_at(0) ^ bit_at(13) ^ bit_at(23) ^ bit_at(38) ^ bit_at(51) ^ bit_at(62);
                state[head] = bit;
                head = (head + 1) % state.size();
                return bit;
            }

        public:
            grain() {
                std::size_t next = 0;
                const auto append = [&](std::size_t value, unsigned bits) {
                    while (bits > 0) {
                        state[next++] = (value >> --bits) & 1;
                    }
                };
                append(1, 2);    // Prime field
                append(0, 4);    // Power-map S-box
                append(field_type::modulus_bits, 12);
                append(width, 12);
                append(policy::full_rounds, 10);
                append(policy::part_rounds, 10);
                std::fill(state.begin() + next, state.end(), 1);
                for (std::size_t i = 0; i < 160; ++i) {
                    step();
                }
            }

            field_type::integral_type sample() {
                field_type::integral_type value = 0;
                for (std::size_t i = 0; i < field_type::modulus_bits; ++i) {
                    while (step() == 0) {
                        step();
                    }
                    value <<= 1;
                    value += step();
                }
                return value;
            }
        };
    }    // namespace detail

    struct permutation_constants {
        std::array<std::array<word_type, width>, rounds> round_constants;
        std::array<std::array<word_type, width>, width> mds_matrix;

        permutation_constants() {
            detail::grain generator;
            for (auto &row : round_constants) {
                for (auto &constant : row) {
                    auto sample = generator.sample();
                    while (sample >= field_type::modulus) {
                        sample = generator.sample();
                    }
                    constant = sample;
                }
            }

            // The Cauchy matrix samples coordinates by reduction, after all round constants.
            std::array<word_type, width> x, y;
            for (auto &coordinate : x) {
                coordinate = generator.sample();
            }
            for (auto &coordinate : y) {
                coordinate = generator.sample();
            }
            for (std::size_t i = 0; i < width; ++i) {
                for (std::size_t j = 0; j < width; ++j) {
                    mds_matrix[i][j] = (x[i] + y[j]).inversed();
                }
            }
        }

        const word_type &get_round_constant(std::size_t round, std::size_t lane) const {
            return round_constants[round][lane];
        }

        void product_with_mds_matrix(policy::state_type &state) const {
            round_functions::product_with_matrix(state, mds_matrix);
        }
    };

    inline const permutation_constants &constants() {
        static const permutation_constants values;
        return values;
    }

    // HashBytesX(msg, 16) in iden3/go-iden3-crypto v0.0.16. Keep frame boundaries
    // and chaining identical for native and circuit users. Nil defines H(empty)=0.
    template<typename Word, typename Pack, typename Compress>
    Word hash_frames(std::size_t byte_length, Pack pack, Compress compress) {
        std::array<Word, rate> frame {};
        Word digest = 0;
        std::size_t lane = 0;
        std::size_t offset = 0;
        while (offset < byte_length) {
            const auto count = std::min(chunk_bytes, byte_length - offset);
            frame[lane++] = pack(offset, count);
            offset += count;
            if (lane == rate || offset == byte_length) {
                digest = compress(frame);
                frame.fill(Word(0));
                frame[0] = digest;
                lane = 1;
            }
        }
        return digest;
    }
}    // namespace nil::blueprint::bbf::nil_poseidon

namespace nil::blueprint::bbf {
    inline std::array<std::uint8_t, 32> nil_poseidon_hash(std::span<const std::uint8_t> bytes) {
        using namespace nil_poseidon;
        const auto pack = [&](std::size_t offset, std::size_t count) {
            field_type::integral_type packed = 0;
            for (auto byte : bytes.subspan(offset, count)) {
                packed = (packed << 8) | byte;
            }
            packed <<= 8 * (chunk_bytes - count);
            return word_type(packed);
        };
        const auto compress = [](const std::array<word_type, rate> &frame) {
            policy::state_type state {};
            std::copy(frame.begin(), frame.end(), state.begin() + 1);
            const auto &params = constants();
            for (std::size_t r = 0; r < rounds; ++r) {
                if (is_full_round(r)) {
                    round_functions::full_round(state, params, r);
                } else {
                    round_functions::partial_round(state, params, r);
                }
            }
            return state[0];
        };
        const auto digest = hash_frames<word_type>(bytes.size(), pack, compress);
        auto integer = static_cast<field_type::integral_type>(digest.data);
        std::array<std::uint8_t, 32> encoded {};
        for (auto i = encoded.rbegin(); i != encoded.rend(); ++i) {
            *i = static_cast<std::uint8_t>(integer & 0xff);
            integer >>= 8;
        }
        return encoded;
    }
}    // namespace nil::blueprint::bbf
