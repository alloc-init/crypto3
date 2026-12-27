#pragma once

#include <nil/blueprint/zkevm_bbf/opcodes/limb_call.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename Field, GenerationStage Stage, bool Static = false, bool AuthenticateTarget = Static>
    using zkevm_call_bbf = zkevm_common::limb_call<Field, Stage, Static, AuthenticateTarget>;

    template<typename FieldType, bool Static = false, bool AuthenticateTarget = Static>
    class zkevm_call_operation : public opcode_abstract<FieldType> {
    public:
        std::size_t rows_amount() override {
            return 5;
        }

        void fill_context(typename generic_component<FieldType, GenerationStage::assignment>::context_type &context,
                          const opcode_input_type<FieldType, GenerationStage::assignment> &state) override {
            zkevm_call_bbf<FieldType, GenerationStage::assignment, Static, AuthenticateTarget> op(context, state);
        }

        void fill_context(typename generic_component<FieldType, GenerationStage::constraints>::context_type &context,
                          const opcode_input_type<FieldType, GenerationStage::constraints> &state) override {
            zkevm_call_bbf<FieldType, GenerationStage::constraints, Static, AuthenticateTarget> op(context, state);
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_small_field
