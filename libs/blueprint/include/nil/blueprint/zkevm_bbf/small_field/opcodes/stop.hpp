#pragma once

#include <nil/blueprint/zkevm_bbf/opcodes/halt.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/context_layout.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename Field, GenerationStage Stage>
    using zkevm_stop_bbf = zkevm_common::stop_component<Field, Stage, context_word_layout<Field, Stage>>;

    template<typename Field>
    class zkevm_stop_operation : public zkevm_common::one_row_opcode<opcode_abstract<Field>, zkevm_stop_bbf> { };
}    // namespace nil::blueprint::bbf::zkevm_small_field
