#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <limits>
#include <utility>
#include <vector>

#include <nil/blueprint/zkevm_bbf/types/zkevm_word.hpp>

namespace nil::blueprint::bbf {
    // The EVM++ block loader supplies a native block number and a 256-bit timestamp.
    // Verifiers must obtain these values from their authenticated execution context.
    struct execution_block_context {
        std::size_t number;
        zkevm_word_type timestamp;

        static constexpr std::size_t word_limbs = 16;
        static constexpr std::size_t number_limbs = 4;
        static_assert(std::numeric_limits<std::size_t>::digits <= 16 * number_limbs);
        static constexpr std::size_t limb_count = number_limbs + word_limbs;

        template<typename Value>
        std::array<Value, limb_count> limbs() const {
            std::array<Value, limb_count> result;
            const auto height = w_to_16(number);
            const auto time = w_to_16(timestamp);
            std::copy(height.end() - number_limbs, height.end(), result.begin());
            std::copy(time.begin(), time.end(), result.begin() + number_limbs);
            return result;
        }

        // Exactly the single public column consumed by the block-context execution profile.
        template<typename Field>
        std::vector<std::vector<typename Field::value_type>> public_inputs(typename Field::value_type challenge) const {
            const auto encoded = limbs<typename Field::value_type>();
            std::vector<typename Field::value_type> column {challenge};
            column.insert(column.end(), encoded.begin(), encoded.end());
            return {std::move(column)};
        }
    };
}    // namespace nil::blueprint::bbf
