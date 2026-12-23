#pragma once

#include <array>
#include <nil/blueprint/bbf/generic.hpp>

namespace nil::blueprint::bbf::zkevm_common {
    template<typename FieldType, GenerationStage stage, std::size_t MaxMemorySize>
    class bounded_memory_range : public generic_component<FieldType, stage> {
        using base = generic_component<FieldType, stage>;
        using base::allocate;
        using base::constrain;
        using base::lookup;
        using typename base::context_type;

        static constexpr std::size_t limb_base = 1u << 16;
        static constexpr std::size_t high_limit = MaxMemorySize / limb_base;
        static_assert(high_limit < limb_base);
        static_assert(FieldType::modulus > 14 * (limb_base - 1));
        // The offset, length and distance to the bound must add without field wraparound.
        static_assert(FieldType::modulus > 3 * (MaxMemorySize + limb_base - 1));

    public:
        using typename base::TYPE;
        static constexpr std::size_t witness_columns = 7;

        struct input_type {
            // Each word starts with its most significant 16-bit limb.
            std::array<TYPE, 16> stack_offset;
            std::array<TYPE, 16> stack_length;
        };

        TYPE memory_offset;
        TYPE length;
        TYPE has_data;

        bounded_memory_range(context_type &context, const input_type &input) : base(context, false) {
            const TYPE offset_high_limb = input.stack_offset[14];
            const TYPE offset_low_limb = input.stack_offset[15];
            const TYPE length_high_limb = input.stack_length[14];
            const TYPE length_low_limb = input.stack_length[15];
            TYPE length_inverse, offset_high, remaining_low, remaining_high;
            if constexpr (stage == GenerationStage::assignment) {
                length = length_high_limb * limb_base + length_low_limb;
                has_data = !length.is_zero();
                length_inverse = length.is_zero() ? TYPE(0) : length.inversed();
                offset_high = has_data * offset_high_limb;
                memory_offset = offset_high * limb_base + has_data * offset_low_limb;
                const TYPE remaining = MaxMemorySize - memory_offset - length;
                remaining_low = remaining.to_integral() % limb_base;
                remaining_high = remaining.to_integral() / limb_base;
            }
            allocate(memory_offset, 0, 0);
            allocate(length, 1, 0);
            allocate(has_data, 2, 0);
            allocate(length_inverse, 3, 0);
            allocate(offset_high, 4, 0);
            allocate(remaining_low, 5, 0);
            allocate(remaining_high, 6, 0);

            if constexpr (stage == GenerationStage::constraints) {
                TYPE upper_offset, upper_length;
                for (std::size_t i = 0; i < input.stack_offset.size(); ++i) {
                    lookup({input.stack_offset[i]}, "chunk_16_bits/full");
                    lookup({input.stack_length[i]}, "chunk_16_bits/full");
                    if (i < 14) {
                        upper_offset += input.stack_offset[i];
                        upper_length += input.stack_length[i];
                    }
                }
                constrain(upper_length);
                constrain(length - length_high_limb * limb_base - length_low_limb);
                constrain(length * length_inverse - has_data);
                constrain(length * (1 - has_data));

                // Zero-length returns ignore the original 256-bit offset.
                constrain(has_data * upper_offset);
                constrain(offset_high - has_data * offset_high_limb);
                constrain(memory_offset - offset_high * limb_base - has_data * offset_low_limb);

                lookup(TYPE(high_limit) - length_high_limb, "chunk_16_bits/full");
                lookup(TYPE(high_limit) - offset_high, "chunk_16_bits/full");
                lookup({remaining_low}, "chunk_16_bits/full");
                lookup({remaining_high}, "chunk_16_bits/full");
                lookup(TYPE(high_limit) - remaining_high, "chunk_16_bits/full");
                constrain(memory_offset + length + remaining_high * limb_base + remaining_low - MaxMemorySize);
            }
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_common
