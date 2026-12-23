#pragma once

#include <nil/blueprint/zkevm_bbf/opcodes/one_row.hpp>

namespace nil::blueprint::bbf::zkevm_common {
    template<typename Field, GenerationStage Stage, typename Layout>
    class start_transaction_component : public generic_component<Field, Stage> {
        using base = generic_component<Field, Stage>;

    public:
        start_transaction_component(typename base::context_type &ctx,
                                    const opcode_input_type<Stage, typename Layout::state_view> &state) :
            base(ctx, false) {
            if constexpr (Stage == GenerationStage::constraints) {
                using TYPE = typename base::TYPE;
                this->constrain(state.pc_next());
                this->constrain(state.stack_size(0));
                this->constrain(state.stack_size(0) - state.stack_size_next());
                this->constrain(state.memory_size(0));
                this->constrain(state.memory_size(0) - state.memory_size_next());
                this->constrain(state.rw_counter(0) - state.call_id(0));
                this->constrain(state.call_id_next() - state.call_id(0));
                this->lookup(Layout::context_scalar(state.call_id(0), call_context_field::depth, TYPE(2)),
                             Layout::table_name);
            }
        }
    };

    template<typename Field, GenerationStage Stage, typename StateView>
    class end_block_component : public generic_component<Field, Stage> {
        using base = generic_component<Field, Stage>;

    public:
        end_block_component(typename base::context_type &ctx, const opcode_input_type<Stage, StateView> &state) :
            base(ctx, false) {
            if constexpr (Stage == GenerationStage::constraints) {
                using TYPE = typename base::TYPE;
                this->constrain((state.opcode_next() - TYPE(opcode_to_number(zkevm_opcode::start_block))) *
                                (state.opcode_next() - TYPE(opcode_to_number(zkevm_opcode::padding))));
            }
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_common
