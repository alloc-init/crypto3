#pragma once

#include <array>
#include <nil/blueprint/components/hashes/poseidon/plonk/poseidon_constants.hpp>
#include <nil/crypto3/hash/poseidon.hpp>

namespace nil::blueprint::test {
    // The Pasta circuits use 55 full rounds with constants added after mixing.
    // Crypto3's standard Poseidon1 permutation has a different round schedule.
    template<typename Field>
    struct pasta_permutation {
        using word_type = typename Field::value_type;
        using state_type = std::array<word_type, 3>;
        using constants = components::detail::poseidon_constants<Field, 3, 55>;

        static void permute(state_type &state) {
            for (auto const &offset : constants::round_constant) {
                for (auto &word : state) {
                    word = word.pow(7);
                }
                auto next = offset;
                for (std::size_t i = 0; i < state.size(); ++i) {
                    for (std::size_t j = 0; j < state.size(); ++j) {
                        next[i] += constants::mds[i][j] * state[j];
                    }
                }
                state = next;
            }
        }
    };

    // Match the legacy DFRI circuit's chaining rule: [previous digest, left, right].
    // Present one word at a time to Crypto3 so partial pairs are padded only at squeeze.
    template<typename Field>
    struct pasta_hash {
        using field_type = Field;
        using policy_type = pasta_hash;
        using word_type = typename Field::value_type;
        using digest_type = word_type;
        using block_type = std::array<word_type, 1>;
        static constexpr std::size_t word_bits = Field::value_bits;
        static constexpr std::size_t digest_bits = word_bits;
        static constexpr std::size_t block_words = 1;
        static constexpr auto stream_processor = crypto3::hashes::detail::stream_processor_type::raw;
        using accumulator_tag = crypto3::accumulators::tag::algebraic_hash<pasta_hash>;

        struct construction {
            struct params_type { };
            struct type {
                using state_type = typename pasta_permutation<Field>::state_type;
                using word_type = typename pasta_hash::word_type;
                using block_type = typename pasta_hash::block_type;
                using digest_type = typename pasta_hash::digest_type;
                static constexpr std::size_t word_bits = pasta_hash::word_bits;
                static constexpr std::size_t state_bits = 3 * word_bits;
                static constexpr std::size_t block_bits = word_bits;
                static constexpr std::size_t digest_words = 1;
                static constexpr std::size_t block_words = 1;

                void absorb(const block_type &block) {
                    if (used == state.size()) {
                        squeeze();
                    }
                    state[used++] = block[0];
                }

                void absorb_with_padding(const block_type &block, std::size_t count) {
                    if (count != 0) {
                        absorb(block);
                    }
                }

                block_type squeeze() {
                    pasta_permutation<Field>::permute(state);
                    state = {state.back(), word_type::zero(), word_type::zero()};
                    used = 1;
                    return {state[0]};
                }

                digest_type digest() {
                    return squeeze()[0];
                }

                void reset() {
                    // The transcript re-absorbs its last challenge immediately after reset.
                    state = {};
                    used = 0;
                }

            private:
                state_type state {};
                std::size_t used = 1;
            };
        };
    };
}    // namespace nil::blueprint::test

namespace nil::crypto3::hashes {
    template<typename Field>
    struct is_poseidon<blueprint::test::pasta_hash<Field>> : std::true_type { };
}    // namespace nil::crypto3::hashes
