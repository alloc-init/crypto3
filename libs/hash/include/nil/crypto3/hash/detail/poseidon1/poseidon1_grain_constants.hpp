#pragma once

#include <algorithm>
#include <array>
#include <cstddef>

#include <nil/crypto3/hash/detail/poseidon1/poseidon1_policy.hpp>

namespace nil {
    namespace crypto3 {
        namespace hashes {
            namespace detail {
                // Original Poseidon power-map parameters as used by circomlib/iden3.
                // Only instantiate for parameter sets with a known matching reference vector.
                template<Poseidon1Policy Policy>
                class poseidon1_grain_constants {
                    using field_type = typename Policy::field_type;
                    using word_type = typename Policy::word_type;
                    static constexpr std::size_t width = Policy::state_words;
                    static constexpr std::size_t rounds = Policy::full_rounds + Policy::part_rounds;

                    // Grain self-shrinking generator used by the original Poseidon parameter script.
                    class grain {
                        std::array<unsigned, 80> state{};
                        std::size_t head = 0;

                        unsigned step() {
                            const auto bit_at = [&](std::size_t i) { return state[(head + i) % state.size()]; };
                            const unsigned bit = bit_at(0) ^ bit_at(13) ^ bit_at(23) ^ bit_at(38) ^ bit_at(51) ^ bit_at(
                                                     62);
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
                            append(1, 2); // Prime field
                            append(0, 4); // Power-map S-box
                            append(field_type::modulus_bits, 12);
                            append(width, 12);
                            append(Policy::full_rounds, 10);
                            append(Policy::part_rounds, 10);
                            std::fill(state.begin() + next, state.end(), 1);
                            for (std::size_t i = 0; i < 160; ++i) {
                                step();
                            }
                        }

                        typename field_type::integral_type sample() {
                            typename field_type::integral_type value = 0;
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

                public:
                    std::array<std::array<word_type, width>, rounds> round_constants;
                    std::array<std::array<word_type, width>, width> mds_matrix;

                    poseidon1_grain_constants() {
                        grain generator;
                        for (auto &row: round_constants) {
                            for (auto &constant: row) {
                                auto sample = generator.sample();
                                while (sample >= field_type::modulus) {
                                    sample = generator.sample();
                                }
                                constant = sample;
                            }
                        }

                        // The Cauchy matrix samples coordinates by reduction, after all round constants.
                        std::array<word_type, width> x, y;
                        for (auto &coordinate: x) {
                            coordinate = generator.sample();
                        }
                        for (auto &coordinate: y) {
                            coordinate = generator.sample();
                        }
                        for (std::size_t i = 0; i < width; ++i) {
                            for (std::size_t j = 0; j < width; ++j) {
                                mds_matrix[i][j] = (x[i] + y[j]).inversed();
                            }
                        }
                    }
                };
            }
        }
    }
} // namespace nil::crypto3::hashes::detail
