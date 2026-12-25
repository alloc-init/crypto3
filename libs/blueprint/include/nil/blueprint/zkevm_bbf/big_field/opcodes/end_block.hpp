#pragma once

#include <nil/blueprint/zkevm_bbf/opcodes/transaction_boundary.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/abstract_opcode.hpp>

namespace nil {
    namespace blueprint {
        namespace bbf {
            namespace zkevm_big_field {
                template<typename Field, GenerationStage Stage>
                using zkevm_end_block_bbf = zkevm_common::end_block_component<Field, Stage, zkevm_state_vars<Field>>;

                template<typename Field>
                class zkevm_end_block_operation : public zkevm_common::one_row_opcode<opcode_abstract<Field>,
                            zkevm_end_block_bbf> {
                };
            }
        }
    }
} // namespace nil::blueprint::bbf::zkevm_big_field
