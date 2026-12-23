#pragma once

#include <nil/blueprint/zkevm_bbf/small_field/opcodes/base_cost_stack_push.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename FieldType, GenerationStage stage>
    class zkevm_gas_bbf : public zkevm_base_cost_stack_push<FieldType, stage> {
        using base = zkevm_base_cost_stack_push<FieldType, stage>;

    public:
        zkevm_gas_bbf(typename generic_component<FieldType, stage>::context_type &context,
                      const opcode_input_type<FieldType, stage> &state) : base(context, state) {
        }
    };

    template<typename FieldType>
    class zkevm_gas_operation : public zkevm_common::component_opcode<opcode_abstract<FieldType>, zkevm_gas_bbf, 1> { };
}    // namespace nil::blueprint::bbf::zkevm_small_field
