#pragma once

#include <algorithm>
#include <array>
#include <vector>

#include <nil/blueprint/zkevm_bbf/small_field/opcodes/base_cost_stack_push.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/root_call_entry.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    // In the root frame of a public message call, ORIGIN and CALLER push the same 160-bit address.
    template<typename Field>
    class zkevm_root_sender_operation : public opcode_abstract<Field> {
        template<GenerationStage stage>
        static void fill(context<Field, stage> &ctx, const opcode_input_type<Field, stage> &state) {
            using value = typename generic_component<Field, stage>::TYPE;
            std::array<value, 16> word {};
            constexpr std::size_t first = word.size() - root_sender_limbs;
            if constexpr (stage == GenerationStage::assignment) {
                const auto sender = state.additional_input();
                if ((sender >> 160) != 0)
                    throw std::invalid_argument("Root sender must fit in 160 bits");
                const auto limbs = w_to_16(sender);
                std::copy(limbs.begin() + first, limbs.end(), word.begin() + first);
            }
            for (std::size_t i = first; i < word.size(); ++i)
                ctx.allocate(word[i], 5 + i - first, 0, column_type::witness);
            if constexpr (stage == GenerationStage::constraints) {
                std::vector<value> tuple {value(1), state.call_id(0)};
                tuple.insert(tuple.end(), word.begin() + first, word.end());
                ctx.lookup(tuple, "zkevm_root_sender");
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
