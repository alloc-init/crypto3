#pragma once

#include <vector>
#include <nil/blueprint/bbf/generic.hpp>

namespace nil::blueprint::bbf::zkevm_common {
    // The host bounds both nibbles to [0,15]. These inverse witnesses select the
    // within-limb power and the position of its nonzero U16 limb.
    template<typename Field, GenerationStage Stage, class T>
    T shift_nibble_selectors(context<Field, Stage> &ctx, const T &low, const T &high, std::vector<T> &low_inverse,
                             std::vector<T> &high_inverse, std::size_t low_row, std::size_t high_row) {
        for (std::size_t i = 0; i < 16; ++i) {
            if constexpr (Stage == GenerationStage::assignment) {
                low_inverse[i] = (low - i).is_zero() ? 0 : (low - i).inversed();
                high_inverse[i] = (high - i).is_zero() ? 0 : (high - i).inversed();
            }
            ctx.allocate(low_inverse[i], i + 32, low_row, column_type::witness);
            ctx.allocate(high_inverse[i], i + 32, high_row, column_type::witness);
            ctx.constrain((low - i) * (1 - (low - i) * low_inverse[i]), "");
            ctx.constrain((high - i) * (1 - (high - i) * high_inverse[i]), "");
        }
        T power = 0;
        for (std::size_t i = 0; i < 16; ++i) {
            power += (1 - (low - i) * low_inverse[i]) * (1u << i);
        }
        return power;
    }
}    // namespace nil::blueprint::bbf::zkevm_common
