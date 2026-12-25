//---------------------------------------------------------------------------//
// Copyright (c) 2024 Elena Tatuzova <e.tatuzova@nil.foundation>
//
// MIT License
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.
//---------------------------------------------------------------------------//

#pragma once

#include <nil/blueprint/zkevm_bbf/opcodes/data_context.hpp>

#include <numeric>
#include <algorithm>

#include <nil/blueprint/zkevm_bbf/big_field/opcodes/abstract_opcode.hpp>

namespace nil {
    namespace blueprint {
        namespace bbf {
            namespace zkevm_big_field {
                template<typename FieldType, GenerationStage stage>
                class zkevm_jump_bbf : generic_component<FieldType, stage> {
                    using typename generic_component<FieldType, stage>::context_type;
                    using generic_component<FieldType, stage>::allocate;
                    using generic_component<FieldType, stage>::copy_constrain;
                    using generic_component<FieldType, stage>::constrain;
                    using generic_component<FieldType, stage>::lookup;
                    using generic_component<FieldType, stage>::lookup_table;

                public:
                    using typename generic_component<FieldType, stage>::TYPE;

                    zkevm_jump_bbf(context_type &context_object,
                                   const opcode_input_type<FieldType, stage> &current_state) : generic_component<
                        FieldType, stage>(context_object, false) {
                        TYPE addr;
                        if constexpr (stage == GenerationStage::assignment) {
                            auto add_chunks = nil::blueprint::w_to_16(current_state.stack_top());
                            addr = add_chunks[15];
                        }
                        allocate(addr, 0, 0);
                        if constexpr (stage == GenerationStage::constraints) {
                            zkevm_common::constrain_jump(context_object, current_state, addr, 8, 1);
                            std::vector<TYPE> tmp;
                            tmp = rw_table<FieldType, stage>::stack_lookup(current_state.call_id(0),
                                                                           current_state.stack_size(0) - 1,
                                                                           current_state.rw_counter(0),
                                                                           TYPE(0), // is_write
                                                                           TYPE(0), // hi bytes are 0
                                                                           addr);
                            lookup(tmp, "zkevm_rw");
                            // JUMP may be done only to JUMPDEST destination
                            tmp = {
                                TYPE(1),
                                addr,
                                0x5b, // JUMPDEST opcode
                                TYPE(1),
                                current_state.bytecode_hash_hi(0),
                                current_state.bytecode_hash_lo(0)
                            };
                            // TODO(oclaw): bytecode check is to be adjusted between nil and placeholder
                            // https://github.com/NilFoundation/placeholder/issues/205
                            lookup(tmp, "zkevm_bytecode");
                        }
                    }
                };

                template<typename FieldType>
                class zkevm_jump_operation : public zkevm_common::component_opcode<opcode_abstract<FieldType>,
                            zkevm_jump_bbf, 1> {
                };

                template<typename FieldType, GenerationStage stage>
                class zkevm_jumpdest_bbf
                        : public zkevm_common::jump_destination<FieldType, stage, opcode_input_type<FieldType, stage>> {
                    using base = zkevm_common::jump_destination<FieldType, stage, opcode_input_type<FieldType, stage>>;

                public:
                    using base::base;
                };

                template<typename FieldType>
                class zkevm_jumpdest_operation
                        : public zkevm_common::one_row_opcode<opcode_abstract<FieldType>, zkevm_jumpdest_bbf> {
                };
            }
        }
    }
} // namespace nil::blueprint::bbf::zkevm_big_field
