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

#include <algorithm>
#include <numeric>

#include <nil/blueprint/zkevm_bbf/types/zkevm_word.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/subcomponents/rw_table.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/subcomponents/memory_cost.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/subcomponents/word_size.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/abstract_opcode.hpp>

namespace nil {
    namespace blueprint {
        namespace bbf {
            namespace zkevm_big_field {
                template<typename FieldType, GenerationStage stage>
                class zkevm_mload_bbf : generic_component<FieldType, stage> {
                    using typename generic_component<FieldType, stage>::context_type;
                    using generic_component<FieldType, stage>::allocate;
                    using generic_component<FieldType, stage>::copy_constrain;
                    using generic_component<FieldType, stage>::constrain;
                    using generic_component<FieldType, stage>::lookup;
                    using generic_component<FieldType, stage>::lookup_table;

                public:
                    using typename generic_component<FieldType, stage>::TYPE;

                    zkevm_mload_bbf(context_type &context_object,
                                    const opcode_input_type<FieldType, stage> &current_state) : generic_component<
                        FieldType, stage>(context_object, false) {
                        using Word_Size = typename zkevm_big_field::word_size<FieldType, stage>;
                        using Memory_Cost = typename zkevm_big_field::memory_cost<FieldType, stage>;
                        TYPE offset, length, current_mem, next_mem, S;
                        std::vector<TYPE> bytes(32);
                        length = 32;
                        if constexpr (stage == GenerationStage::assignment) {
                            auto address = zkevm_common::packed_memory_address(current_state.stack_top(), 32);
                            offset = address;
                            current_mem = current_state.memory_size();
                            next_mem = std::max(offset + length, current_mem);
                            S = next_mem > current_mem;
                            for (std::size_t i = 0; i < 32; i++) {
                                auto b = w_to_8(current_state.memory(address + i))[31];
                                bytes[i] = TYPE(b);
                            }
                        }

                        zkevm_common::allocate_word_bytes < true > (context_object, bytes, 16);

                        zkevm_common::constrain_byte_memory_access(context_object, offset, length, current_mem,
                                                                   next_mem, S);

                        const TYPE memory_expansion_cost =
                                zkevm_common::memory_expansion_from_bytes<Memory_Cost>(
                                    context_object, current_mem, next_mem).first;

                        if constexpr (stage == GenerationStage::constraints) {
                            constrain(current_state.pc_next() - current_state.pc(1) - 1); // PC transition
                            constrain(current_state.gas(0) - current_state.gas_next() - 3 -
                                      memory_expansion_cost); // GAS transition
                            constrain(current_state.stack_size(1) - current_state.stack_size_next());
                            // stack_size transition
                            constrain(current_state.memory_size(0) - current_mem); // memory_size transition
                            constrain(current_state.memory_size_next() - next_mem); // memory_size transition
                            constrain(current_state.rw_counter_next() - current_state.rw_counter(1) -
                                      34); // rw_counter transition

                            auto V_128 = chunks8_to_chunks128<TYPE>(bytes);
                            std::vector<TYPE> tmp;
                            tmp = rw_table<FieldType, stage>::stack_lookup(current_state.call_id(1),
                                                                           current_state.stack_size(1) - 1,
                                                                           current_state.rw_counter(1),
                                                                           TYPE(0), // is_write
                                                                           TYPE(0), // hi bytes are 0
                                                                           offset);
                            lookup(tmp, "zkevm_rw");
                            zkevm_common::lookup_memory_word < false, rw_table<FieldType, stage> > (
                                context_object, current_state, offset, offset, bytes, "zkevm_rw");
                            tmp = rw_table<FieldType, stage>::stack_lookup(current_state.call_id(1),
                                                                           current_state.stack_size(1) - 1,
                                                                           current_state.rw_counter(1) + 33,
                                                                           TYPE(1), // is_write
                                                                           V_128.first, // hi bytes are 0
                                                                           V_128.second);
                            lookup(tmp, "zkevm_rw");
                        }
                    }
                };

                template<typename FieldType>
                class zkevm_mload_operation
                        : public zkevm_common::component_opcode<opcode_abstract<FieldType>, zkevm_mload_bbf, 2> {
                };
            }
        }
    }
} // namespace nil::blueprint::bbf::zkevm_big_field
