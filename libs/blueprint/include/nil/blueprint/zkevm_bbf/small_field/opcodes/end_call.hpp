#pragma once

#include <nil/blueprint/zkevm_bbf/opcodes/limb_end_call.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename Field, GenerationStage Stage, bool BindStatic = false>
    using zkevm_end_call_bbf = zkevm_common::limb_end_call<Field, Stage, BindStatic>;

    template<typename FieldType, bool BindStatic = false>
    class zkevm_end_call_operation : public opcode_abstract<FieldType> {
    public:
        virtual void
            fill_context(typename generic_component<FieldType, GenerationStage::assignment>::context_type &context,
                         const opcode_input_type<FieldType, GenerationStage::assignment> &current_state) override {
            zkevm_end_call_bbf<FieldType, GenerationStage::assignment, BindStatic> bbf_obj(context, current_state);
        }

        virtual void
            fill_context(typename generic_component<FieldType, GenerationStage::constraints>::context_type &context,
                         const opcode_input_type<FieldType, GenerationStage::constraints> &current_state) override {
            zkevm_end_call_bbf<FieldType, GenerationStage::constraints, BindStatic> bbf_obj(context, current_state);
        }

        virtual std::size_t rows_amount() override {
            return 1;
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_small_field
