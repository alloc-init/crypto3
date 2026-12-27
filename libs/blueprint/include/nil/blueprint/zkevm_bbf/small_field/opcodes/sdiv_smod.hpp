#pragma once

#include <nil/blueprint/zkevm_bbf/small_field/opcodes/div_mod.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename FieldType, GenerationStage stage>
    using zkevm_sdiv_smod_bbf = zkevm_div_mod_bbf<FieldType, stage, true>;

    template<typename FieldType>
    using zkevm_sdiv_smod_operation = zkevm_div_mod_operation<FieldType, true>;
}    // namespace nil::blueprint::bbf::zkevm_small_field
