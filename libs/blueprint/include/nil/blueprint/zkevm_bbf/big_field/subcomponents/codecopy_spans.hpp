#pragma once

#include <array>
#include <nil/blueprint/zkevm_bbf/opcodes/memory_access.hpp>
#include <nil/blueprint/zkevm_bbf/types/zkevm_word.hpp>

namespace nil::blueprint::bbf::zkevm_big_field {
    // Clips the public-code source interval using a full EVM word. The copy table has
    // separate events for actual code bytes and the remaining right-hand zero fill.
    template<typename Field, GenerationStage Stage>
    class codecopy_spans : generic_component<Field, Stage> {
        using base = generic_component<Field, Stage>;

    public:
        using typename base::TYPE;
        TYPE source_high, code_size, data_length, zero_length, has_code, has_zero;

        template<class State>
        codecopy_spans(typename base::context_type &ctx, const State &state, const TYPE &source_low,
                       const TYPE &length) : base(ctx, false) {
            std::array<TYPE, 8> source_limbs {};
            if constexpr (Stage == GenerationStage::assignment) {
                const auto source = state.stack_top(1);
                source_high = w_hi<Field>(source);
                auto chunks = w_to_16(source);
                for (std::size_t i = 0; i < 8; ++i)
                    source_limbs[i] = chunks[15 - i];
                code_size = state.bytecode_size();
            }
            this->allocate(source_high, 39, 0);
            this->allocate(code_size, 41, 0);
            TYPE packed {}, upper = source_high;
            typename Field::value_type limb_weight = 1;
            for (std::size_t i = 0; i < 8; ++i) {
                this->allocate(source_limbs[i], 7 + i, 0);
                this->lookup(source_limbs[i], "chunk_16_bits/full");
                packed = packed + source_limbs[i] * limb_weight;
                limb_weight *= 65536;
                if (i >= 2)
                    upper += source_limbs[i];
            }
            this->constrain(packed - source_low);
            const TYPE source32 = source_limbs[0] + 65536 * source_limbs[1];
            auto nonzero = [&](const TYPE &x, unsigned bit_col, unsigned inv_col) {
                TYPE bit, inverse;
                if constexpr (Stage == GenerationStage::assignment) {
                    bit = !x.is_zero();
                    inverse = x.is_zero() ? TYPE(0) : x.inversed();
                }
                this->allocate(bit, bit_col, 0);
                this->allocate(inverse, inv_col, 1);
                this->constrain(bit - x * inverse);
                this->constrain(x * (1 - bit));
                return bit;
            };
            const TYPE high_source = nonzero(upper, 15, 37);
            TYPE source_beyond, source_or_size;
            if constexpr (Stage == GenerationStage::assignment) {
                source_beyond = source32 > code_size;
                source_or_size = std::max(source32, code_size);
            }
            this->allocate(source_beyond, 16, 0);
            this->allocate(source_or_size, 38, 1);
            zkevm_common::constrain_bounded_memory_max(ctx, code_size, source32, source_or_size, source_beyond, 0, 17);
            const TYPE available = (1 - high_source) * (source_or_size - source32);
            TYPE extends_past_code;
            if constexpr (Stage == GenerationStage::assignment) {
                data_length = std::min(length, available);
                extends_past_code = length > available;
            }
            this->allocate(extends_past_code, 23, 0);
            this->allocate(data_length, 39, 1);
            zkevm_common::constrain_bounded_memory_max(ctx, available, length, available + length - data_length,
                                                       extends_past_code, 1, 0);
            zero_length = length - data_length;
            has_code = nonzero(data_length, 24, 40);
            has_zero = nonzero(zero_length, 25, 41);
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_big_field
