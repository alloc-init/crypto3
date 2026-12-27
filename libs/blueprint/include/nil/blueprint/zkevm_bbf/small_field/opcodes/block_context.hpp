#pragma once

#include <array>
#include <vector>

#include <nil/blueprint/zkevm_bbf/small_field/opcodes/base_cost_stack_push.hpp>
#include <nil/blueprint/zkevm_bbf/types/execution_block_context.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename Field, zkevm_opcode Opcode>
    class zkevm_block_context_operation : public opcode_abstract<Field> {
        static_assert(Opcode == zkevm_opcode::NUMBER || Opcode == zkevm_opcode::TIMESTAMP);

        template<GenerationStage stage>
        static void fill(context<Field, stage> &ctx, const opcode_input_type<Field, stage> &state) {
            using value = typename generic_component<Field, stage>::TYPE;
            std::array<value, execution_block_context::word_limbs> word {};
            constexpr std::size_t first =
                Opcode == zkevm_opcode::NUMBER ? word.size() - execution_block_context::number_limbs : 0;
            if constexpr (stage == GenerationStage::assignment) {
                const auto limbs = w_to_16(state.additional_input());
                std::copy(limbs.begin() + first, limbs.end(), word.begin() + first);
            }
            // Columns 0..4 are reserved for the gas and stack bounds in the common push gadget.
            for (std::size_t i = first; i < word.size(); ++i) {
                ctx.allocate(word[i], 5 + i - first, 0, column_type::witness);
            }
            if constexpr (stage == GenerationStage::constraints) {
                std::vector<value> tuple {value(opcode_to_number(Opcode))};
                tuple.insert(tuple.end(), word.begin(), word.end());
                ctx.lookup(tuple, "zkevm_block_context");
            }
            zkevm_base_cost_stack_push<Field, stage> push(ctx, state, word);
        }

    public:
        std::size_t rows_amount() override {
            return 1;
        }

        void fill_context(context<Field, GenerationStage::assignment> &ctx,
                          const opcode_input_type<Field, GenerationStage::assignment> &state) override {
            fill(ctx, state);
        }

        void fill_context(context<Field, GenerationStage::constraints> &ctx,
                          const opcode_input_type<Field, GenerationStage::constraints> &state) override {
            fill(ctx, state);
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_small_field
