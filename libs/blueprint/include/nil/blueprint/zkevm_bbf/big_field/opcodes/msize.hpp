#pragma once

#include <nil/blueprint/zkevm_bbf/opcodes/data_context.hpp>

#include <nil/blueprint/zkevm_bbf/big_field/subcomponents/word_size.hpp>

#include <numeric>
#include <algorithm>

#include <nil/blueprint/zkevm_bbf/types/zkevm_word.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/abstract_opcode.hpp>

namespace nil {
    namespace blueprint {
        namespace bbf {
            namespace zkevm_big_field {
                template<typename FieldType, GenerationStage stage>
                class zkevm_msize_bbf : generic_component<FieldType, stage> {
                    using typename generic_component<FieldType, stage>::context_type;
                    using generic_component<FieldType, stage>::allocate;
                    using generic_component<FieldType, stage>::copy_constrain;
                    using generic_component<FieldType, stage>::constrain;
                    using generic_component<FieldType, stage>::lookup;
                    using generic_component<FieldType, stage>::lookup_table;

                public:
                    using typename generic_component<FieldType, stage>::TYPE;

                    zkevm_msize_bbf(context_type &context_object,
                                    const opcode_input_type<FieldType, stage> &current_state) : generic_component<
                        FieldType, stage>(context_object, false) {
                        TYPE byte_size;
                        if constexpr (stage == GenerationStage::assignment)
                            byte_size = current_state.memory_size();
                        else
                            byte_size = current_state.memory_size(0);
                        auto word_ctx = context_object.subcontext({32, 33, 34}, 0, 1);
                        const word_size<FieldType, stage> words(word_ctx, byte_size);
                        if constexpr (stage == GenerationStage::constraints) {
                            zkevm_common::constrain_scalar_push(context_object, current_state);
                            constrain(current_state.memory_size_next() - current_state.memory_size(0));

                            lookup(rw_table<FieldType, stage>::stack_lookup(current_state.call_id(0),
                                                                            current_state.stack_size(0),
                                                                            current_state.rw_counter(0),
                                                                            TYPE(1), // is_write
                                                                            0,
                                                                            words.size * 32),
                                   "zkevm_rw");
                        }
                    }
                };

                template<typename FieldType>
                class zkevm_msize_operation
                        : public zkevm_common::component_opcode<opcode_abstract<FieldType>, zkevm_msize_bbf, 1> {
                };
            }
        }
    }
} // namespace nil::blueprint::bbf::zkevm_big_field
