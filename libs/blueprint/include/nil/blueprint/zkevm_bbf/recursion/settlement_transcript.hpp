#pragma once

#include <algorithm>
#include <array>
#include <numeric>
#include <type_traits>
#include <vector>

#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/keccak_single_block_bytes.hpp>
#include <nil/crypto3/algebra/fields/alt_bn128/scalar_field.hpp>

namespace nil::blueprint::bbf::zkevm_recursion {
    // One digest absorption followed by one BN254 challenge in the settlement
    // verifier's fiat_shamir_heuristic_sequential<keccak_1600<256>> transcript.
    // A caller composing steps supplies its constrained previous state and commitment.
    template<typename Field, GenerationStage stage>
    class settlement_transcript_step : public generic_component<Field, stage> {
        static_assert(std::is_same_v<Field, crypto3::algebra::fields::alt_bn128_scalar_field<254>>);
        using base = generic_component<Field, stage>;
        using keccak = zkevm_small_field::keccak_single_block_bytes<Field, stage>;

    public:
        using typename base::context_type;
        using typename base::table_params;
        using typename base::TYPE;
        using digest = std::array<TYPE, 32>;
        struct input_type {
            digest previous_state, commitment, next_state;
            TYPE challenge;
        };
        static constexpr bool reproducible_setup = true;

        static table_params get_minimal_requirements() {
            return {keccak::witnesses, 1, 0, keccak::get_rows(64) + keccak::get_rows(32) + 1};
        }

        static void allocate_public_inputs(context_type &ctx, input_type &data) {
            std::size_t row = 0;
            for (auto *word : {&data.previous_state, &data.commitment, &data.next_state}) {
                for (auto &byte : *word)
                    ctx.allocate(byte, 0, row++, column_type::public_input);
            }
            ctx.allocate(data.challenge, 0, row, column_type::public_input);
        }

        settlement_transcript_step(context_type &ctx, const input_type &data) : base(ctx, false) {
            std::array<TYPE, 64> absorbed;
            std::copy(data.previous_state.begin(), data.previous_state.end(), absorbed.begin());
            std::copy(data.commitment.begin(), data.commitment.end(), absorbed.begin() + 32);
            std::vector<std::size_t> columns(keccak::witnesses);
            std::iota(columns.begin(), columns.end(), 0);
            const auto absorb_rows = keccak::get_rows(64);
            const auto challenge_rows = keccak::get_rows(32);
            auto absorb_context = ctx.subcontext(columns, 0, absorb_rows);
            keccak absorb(absorb_context, absorbed);
            auto challenge_context = ctx.subcontext(columns, absorb_rows, challenge_rows);
            keccak squeeze(challenge_context, absorb.result);

            // Crypto3 interprets the entire squeezed digest as a big-endian
            // integer and reduces modulo Fr. The next transcript step retains
            // all 32 digest bytes, even when the field conversion reduces them.
            const auto row = absorb_rows + challenge_rows;
            TYPE packed = 0;
            for (std::size_t i = 0; i < squeeze.result.size(); ++i) {
                TYPE byte {};
                if constexpr (stage == GenerationStage::assignment)
                    byte = squeeze.result[i];
                this->allocate(byte, i, row);
                this->copy_constrain(byte, squeeze.result[i]);
                this->copy_constrain(byte, data.next_state[i]);
                packed = packed * 256 + byte;
            }
            this->allocate(packed, squeeze.result.size(), row);
            this->copy_constrain(packed, data.challenge);
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_recursion
