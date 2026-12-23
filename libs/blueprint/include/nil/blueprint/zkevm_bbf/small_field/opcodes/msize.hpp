#pragma once

#include <nil/blueprint/zkevm_bbf/opcodes/one_row.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <stdexcept>

#include <nil/blueprint/zkevm_bbf/small_field/opcodes/base_cost_stack_push.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename FieldType, GenerationStage stage>
    class zkevm_msize_bbf : generic_component<FieldType, stage> {
        using typename generic_component<FieldType, stage>::context_type;
        using typename generic_component<FieldType, stage>::TYPE;
        using generic_component<FieldType, stage>::allocate;
        using generic_component<FieldType, stage>::constrain;

    public:
        zkevm_msize_bbf(context_type &context, const opcode_input_type<FieldType, stage> &state) :
            generic_component<FieldType, stage>(context, false) {
            constexpr std::size_t word_bytes = 32;
            constexpr std::size_t words_per_limb = (1 << 16) / word_bytes;
            constexpr std::size_t max_words = std::numeric_limits<std::uint32_t>::max() / word_bytes;
            static_assert(FieldType::modulus > max_words);

            std::array<TYPE, 16> value {};
            auto &low = value[15];
            auto &high = value[14];
            TYPE low_words;
            if constexpr (stage == GenerationStage::assignment) {
                const auto memory_bytes = state.memory_size();
                if (memory_bytes > max_words * word_bytes) {
                    throw std::out_of_range("MSIZE must fit in two 16-bit limbs");
                }
                const auto words = (memory_bytes + word_bytes - 1) / word_bytes;
                low_words = words % words_per_limb;
                low = words % words_per_limb * word_bytes;
                high = words / words_per_limb;
            }

            allocate(low, 0, 0);
            allocate(high, 1, 0);
            allocate(low_words, 2, 0);
            constrain(low - low_words * word_bytes);

            if constexpr (stage == GenerationStage::constraints) {
                // The circuit state stores memory in 32-byte words, including any partial host word.
                constrain(state.memory_size(0) - high * words_per_limb - low_words);
            }

            auto push_context = context.subcontext({5, 6, 7, 8, 9}, 0, 1);
            zkevm_base_cost_stack_push<FieldType, stage> push(push_context, state, value);
        }
    };

    template<typename FieldType>
    class zkevm_msize_operation
        : public zkevm_common::component_opcode<opcode_abstract<FieldType>, zkevm_msize_bbf, 1> { };
}    // namespace nil::blueprint::bbf::zkevm_small_field
