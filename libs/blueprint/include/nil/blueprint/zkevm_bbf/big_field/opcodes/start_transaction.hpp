#pragma once

#include <nil/blueprint/zkevm_bbf/opcodes/transaction_boundary.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/context_layout.hpp>

namespace nil {
    namespace blueprint {
        namespace bbf {
            namespace zkevm_big_field {
                template<typename Field, GenerationStage Stage>
                using zkevm_start_transaction_bbf =
                zkevm_common::start_transaction_component<Field, Stage, context_word_layout<Field, Stage>>;

                template<typename Field>
                class zkevm_start_transaction_operation
                        : public zkevm_common::one_row_opcode<opcode_abstract<Field>, zkevm_start_transaction_bbf> {
                };
            }
        }
    }
} // namespace nil::blueprint::bbf::zkevm_big_field
