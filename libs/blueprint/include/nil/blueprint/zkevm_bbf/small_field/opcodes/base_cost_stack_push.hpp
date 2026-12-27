#pragma once

#include <nil/blueprint/zkevm_bbf/small_field/opcodes/context_layout.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename Field, GenerationStage Stage>
    using zkevm_base_cost_stack_push =
        zkevm_common::base_cost_stack_push<Field, Stage, context_word_layout<Field, Stage>>;
}
