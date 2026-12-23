#pragma once

#include <nil/blueprint/zkevm_bbf/small_field/opcodes/memory_slice_layout.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename Field, GenerationStage Stage>
    using zkevm_keccak_bbf = zkevm_common::memory_slice_opcode<Field, Stage, memory_slice_layout<Field, Stage>, true>;

    template<typename Field>
    class zkevm_keccak_operation : public zkevm_common::component_opcode<opcode_abstract<Field>, zkevm_keccak_bbf, 2> {
    };
}    // namespace nil::blueprint::bbf::zkevm_small_field
