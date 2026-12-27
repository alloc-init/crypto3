#pragma once

#include <nil/blueprint/zkevm_bbf/big_field/opcodes/context_layout.hpp>

namespace nil {
    namespace blueprint {
        namespace bbf {
            namespace zkevm_big_field {
                template<typename Field, GenerationStage Stage>
                using zkevm_address_bbf = zkevm_common::context_word_push<Field, Stage, context_word_layout<Field,
                        Stage>,
                    call_context_field::call_context_address>;

                template<typename Field>
                class zkevm_address_operation : public zkevm_common::one_row_opcode<opcode_abstract<Field>,
                            zkevm_address_bbf> {
                };
            }
        }
    }
} // namespace nil::blueprint::bbf::zkevm_big_field
