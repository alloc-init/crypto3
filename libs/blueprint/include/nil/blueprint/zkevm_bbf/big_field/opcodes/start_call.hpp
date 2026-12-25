#pragma once

#include <nil/blueprint/zkevm_bbf/big_field/opcodes/reserved_call_frame.hpp>

namespace nil {
    namespace blueprint {
        namespace bbf {
            namespace zkevm_big_field {
                template<typename Field, GenerationStage Stage>
                using zkevm_start_call_bbf = reserved_call_frame<Field, Stage>;

                template<typename Field>
                class zkevm_start_call_operation
                        : public zkevm_common::one_row_opcode<opcode_abstract<Field>, zkevm_start_call_bbf> {
                };
            }
        }
    }
} // namespace nil::blueprint::bbf::zkevm_big_field
