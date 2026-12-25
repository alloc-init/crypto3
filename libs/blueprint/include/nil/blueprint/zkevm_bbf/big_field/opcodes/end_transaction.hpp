#pragma once

#include <nil/blueprint/zkevm_bbf/big_field/opcodes/abstract_opcode.hpp>
#include <nil/blueprint/zkevm_bbf/opcodes/one_row.hpp>

namespace nil {
    namespace blueprint {
        namespace bbf {
            namespace zkevm_big_field {
                template<typename FieldType, GenerationStage Stage>
                class zkevm_end_transaction_bbf
                        : public zkevm_common::end_transaction_component<FieldType, Stage, zkevm_state_vars<
                            FieldType>> {
                    using base = zkevm_common::end_transaction_component<FieldType, Stage, zkevm_state_vars<FieldType>>;

                public:
                    using base::base;
                };

                template<typename FieldType>
                class zkevm_end_transaction_operation
                        : public zkevm_common::one_row_opcode<opcode_abstract<FieldType>, zkevm_end_transaction_bbf> {
                };
            }
        }
    }
} // namespace nil::blueprint::bbf::zkevm_big_field
