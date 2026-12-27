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

#include <nil/blueprint/zkevm_bbf/opcodes/memory_access.hpp>
#include <nil/blueprint/zkevm_bbf/opcodes/data_context.hpp>

#include <numeric>
#include <algorithm>

#include <nil/blueprint/zkevm_bbf/big_field/opcodes/abstract_opcode.hpp>

namespace nil {
    namespace blueprint {
        namespace bbf {
            namespace zkevm_big_field {
                template<typename FieldType, GenerationStage stage>
                class zkevm_calldataload_bbf : generic_component<FieldType, stage> {
                    using typename generic_component<FieldType, stage>::context_type;
                    using generic_component<FieldType, stage>::allocate;
                    using generic_component<FieldType, stage>::copy_constrain;
                    using generic_component<FieldType, stage>::constrain;
                    using generic_component<FieldType, stage>::lookup;
                    using generic_component<FieldType, stage>::lookup_table;

                public:
                    using typename generic_component<FieldType, stage>::TYPE;

                    zkevm_calldataload_bbf(context_type &context_object,
                                           const opcode_input_type<FieldType, stage> &current_state) : generic_component
                        <FieldType, stage>(context_object, false) {
                        TYPE offset; // Offset
                        std::vector<TYPE> bytes(32); // Loaded value

                        if constexpr (stage == GenerationStage::assignment) {
                            auto address = w_to_16(current_state.stack_top())[15];
                            offset = address;
                            zkevm_common::read_calldata_word(current_state, address, bytes);
                        }
                        // Allocate bytes in two rows to prevent too much of lookup constraints to rw_table
                        for (std::size_t i = 0; i < 16; i++) {
                            allocate(bytes[i], i + 16, 0);
                            allocate(bytes[i + 16], i + 16, 1);
                        }
                        allocate(offset, 0, 0);
                        auto V_128 = chunks8_to_chunks128<TYPE>(bytes);

                        if constexpr (stage == GenerationStage::constraints) {
                            zkevm_common::constrain_calldata_word_load(context_object, current_state, 0);
                            constrain(current_state.rw_counter_next() - current_state.rw_counter(0) -
                                      34); // rw_counter transition

                            // Read offset from stack
                            lookup(rw_table<FieldType, stage>::stack_lookup(current_state.call_id(1),
                                                                            current_state.stack_size(1) - 1,
                                                                            current_state.rw_counter(1),
                                                                            TYPE(0), // is_write
                                                                            TYPE(0), // hi bytes are 0
                                                                            offset),
                                   "zkevm_rw");

                            // Read 32 bytes from calldata
                            zkevm_common::lookup_calldata_word<rw_table<FieldType, stage>>(
                                context_object, current_state, offset,
                                offset, bytes, "zkevm_rw");

                            // Write result to stack
                            lookup(rw_table<FieldType, stage>::stack_lookup(current_state.call_id(1),
                                                                            current_state.stack_size(1) - 1,
                                                                            current_state.rw_counter(1) + 33,
                                                                            TYPE(1), // is_write
                                                                            V_128.first, // hi bytes are 0
                                                                            V_128.second),
                                   "zkevm_rw");
                        }
                    }
                };

                template<typename FieldType>
                class zkevm_calldataload_operation
                        : public zkevm_common::component_opcode<opcode_abstract<FieldType>, zkevm_calldataload_bbf, 2> {
                };
            }
        }
    }
} // namespace nil::blueprint::bbf::zkevm_big_field
