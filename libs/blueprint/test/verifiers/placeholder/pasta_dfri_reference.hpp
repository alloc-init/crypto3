#ifndef BLUEPRINT_TEST_PASTA_DFRI_REFERENCE_HPP
#define BLUEPRINT_TEST_PASTA_DFRI_REFERENCE_HPP

#include <limits>
#include <nil/crypto3/algebra/curves/pallas.hpp>
#include <nil/crypto3/hash/poseidon.hpp>
#include <nil/crypto3/math/algorithms/unity_root.hpp>
#include <nil/crypto3/zk/commitments/polynomial/lpc.hpp>
#include "../../hashes/plonk/pasta_poseidon_reference.hpp"

namespace nil::blueprint::test {

    using pasta_dfri_field = crypto3::algebra::curves::pallas::base_field_type;

    // The recursive circuit retains only the last word of each three-word Kimchi permutation.
    struct pasta_dfri_sponge {
        using word_type = pasta_dfri_field::value_type;
        using block_type = std::array<word_type, 2>;
        using state_type = pasta_state<pasta_dfri_field>;
        using digest_type = word_type;
        static constexpr std::size_t word_bits = pasta_dfri_field::value_bits;
        static constexpr std::size_t block_words = 2;
        static constexpr std::size_t block_bits = 2 * word_bits;
        static constexpr std::size_t state_bits = 3 * word_bits;

        void absorb(const word_type &word) {
            if (next_word == state.size()) {
                squeeze();
            }
            state[next_word++] = word;
        }

        void absorb_with_padding(const block_type &block, std::size_t filled = block_words) {
            for (std::size_t i = 0; i < filled; ++i) {
                absorb(block[i]);
            }
        }

        void absorb(const block_type &block) {
            absorb_with_padding(block);
        }

        word_type squeeze() {
            auto result = calculate_expected_poseidon<pasta_dfri_field>(state).back();
            state = {result, 0, 0};
            next_word = 1;
            return result;
        }

        digest_type digest() {
            return squeeze();
        }

    private:
        state_type state {};
        std::size_t next_word = 1;
    };

    struct pasta_dfri_hash {
        using word_type = pasta_dfri_sponge::word_type;
        using block_type = pasta_dfri_sponge::block_type;
        using digest_type = word_type;
        static constexpr std::size_t word_bits = pasta_dfri_sponge::word_bits;
        static constexpr std::size_t block_words = pasta_dfri_sponge::block_words;
        static constexpr std::size_t digest_bits = word_bits;
        static constexpr auto stream_processor = crypto3::hashes::detail::stream_processor_type::raw;
        using accumulator_tag = crypto3::accumulators::tag::algebraic_hash<pasta_dfri_hash>;
        struct construction {
            struct params_type { };
            using type = pasta_dfri_sponge;
        };
    };

}    // namespace nil::blueprint::test

namespace nil::crypto3::zk::transcript {
    template<>
    struct fiat_shamir_heuristic_sequential<blueprint::test::pasta_dfri_hash> {
        using hash_type = blueprint::test::pasta_dfri_hash;
        using field_type = blueprint::test::pasta_dfri_field;

        fiat_shamir_heuristic_sequential() = default;

        template<typename Range>
        explicit fiat_shamir_heuristic_sequential(const Range &initial_state) {
            if (!initial_state.empty()) {
                (*this)(initial_state);
            }
        }

        void operator()(const field_type::value_type &word) {
            sponge.absorb(word);
        }

        template<typename Range>
        void operator()(const Range &words) {
            sponge.absorb(static_cast<hash_type::digest_type>(hash<hash_type>(words)));
        }

        template<typename Field>
        typename Field::value_type challenge() {
            static_assert(std::is_same_v<Field, field_type>);
            return sponge.squeeze();
        }

        template<typename Integral>
        Integral int_challenge() {
            return static_cast<Integral>(sponge.squeeze().to_integral() & std::numeric_limits<Integral>::max());
        }

    private:
        blueprint::test::pasta_dfri_sponge sponge;
    };
}    // namespace nil::crypto3::zk::transcript

namespace nil::blueprint::test {
    using pasta_dfri = crypto3::zk::commitments::list_polynomial_commitment<
        pasta_dfri_field,
        crypto3::zk::commitments::list_polynomial_commitment_params<pasta_dfri_hash, pasta_dfri_hash, 2>>;
}

namespace nil::crypto3::zk::algorithms::detail {
    // Translate the circuit's subgroup projection into the domain index taken by the native FRI code.
    template<>
    inline auto query_challenge<blueprint::test::pasta_dfri::fri_type>(
        blueprint::test::pasta_dfri::fri_type::transcript_type &transcript, std::size_t domain_size) {
        using field_type = blueprint::test::pasta_dfri_field;
        const auto x = transcript.challenge<field_type>().pow((field_type::modulus - 1) / domain_size);
        const auto omega = math::unity_root<field_type>(domain_size);
        auto point = field_type::value_type::one();
        for (std::size_t i = 0; i < domain_size; ++i, point *= omega) {
            if (point == x) {
                return field_type::value_type(i);
            }
        }
        throw std::invalid_argument("Query challenge did not project into the FRI domain");
    }
}    // namespace nil::crypto3::zk::algorithms::detail

#endif
