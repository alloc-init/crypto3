#pragma once

#include <nil/blueprint/zkevm_bbf/opcodes/limb_start_call.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename Field, GenerationStage Stage>
    using zkevm_start_call_bbf = zkevm_common::limb_start_call<Field, Stage>;

    template<typename Field>
    class zkevm_start_call_operation
        : public zkevm_common::component_opcode<opcode_abstract<Field>, zkevm_start_call_bbf, 1> { };
}    // namespace nil::blueprint::bbf::zkevm_small_field
