#pragma once

#include <nil/blueprint/zkevm_bbf/big_field/opcodes/abstract_opcode.hpp>
#include <nil/blueprint/zkevm_bbf/opcodes/one_row.hpp>

namespace nil {
    namespace blueprint {
        namespace bbf {
            namespace zkevm_big_field {
                template<typename FieldType, GenerationStage Stage>
                class zkevm_start_block_bbf
                        : public zkevm_common::start_block_component<FieldType, Stage, zkevm_state_vars<FieldType>> {
                    using base = zkevm_common::start_block_component<FieldType, Stage, zkevm_state_vars<FieldType>>;

                public:
                    using base::base;
                };

                template<typename FieldType>
                class zkevm_start_block_operation
                        : public zkevm_common::one_row_opcode<opcode_abstract<FieldType>, zkevm_start_block_bbf> {
                };
            }
        }
    }
} // namespace nil::blueprint::bbf::zkevm_big_field
