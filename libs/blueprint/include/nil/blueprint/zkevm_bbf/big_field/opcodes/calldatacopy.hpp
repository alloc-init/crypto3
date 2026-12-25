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

#include <nil/blueprint/zkevm_bbf/big_field/subcomponents/rw_table.hpp>

#include <nil/blueprint/zkevm_bbf/opcodes/one_row.hpp>

#include <nil/blueprint/zkevm_bbf/opcodes/memory_access.hpp>

#include <algorithm>
#include <numeric>

#include <nil/blueprint/zkevm_bbf/big_field/opcodes/abstract_opcode.hpp>

namespace nil {
    namespace blueprint {
        namespace bbf {
            namespace zkevm_big_field {
                template<typename FieldType, GenerationStage stage>
                class zkevm_calldatacopy_bbf : generic_component<FieldType, stage> {
                    using typename generic_component<FieldType, stage>::context_type;
                    using generic_component<FieldType, stage>::allocate;
                    using generic_component<FieldType, stage>::copy_constrain;
                    using generic_component<FieldType, stage>::constrain;
                    using generic_component<FieldType, stage>::lookup;
                    using generic_component<FieldType, stage>::lookup_table;

                public:
                    using typename generic_component<FieldType, stage>::TYPE;

                    zkevm_calldatacopy_bbf(context_type &context_object,
                                           const opcode_input_type<FieldType, stage> &current_state) : generic_component
                        <FieldType, stage>(context_object, false) {
                        using Word_Size = typename zkevm_big_field::word_size<FieldType, stage>;
                        using Memory_Cost = typename zkevm_big_field::memory_cost<FieldType, stage>;

                        TYPE dest_offset, offset, length, current_mem, next_mem, S, length_inv, is_length_non_zero,
                                dest_high,
                                source_high;

                        if constexpr (stage == GenerationStage::assignment) {
                            dest_offset = w_lo<FieldType>(current_state.stack_top());
                            dest_high = w_hi<FieldType>(current_state.stack_top());
                            source_high = w_hi<FieldType>(current_state.stack_top(1));
                            offset = w_lo<FieldType>(current_state.stack_top(1));
                            length = w_lo<FieldType>(current_state.stack_top(2));
                            current_mem = current_state.memory_size();
                            next_mem = length.is_zero() ? current_mem : std::max(dest_offset + length, current_mem);
                            S = next_mem > current_mem;
                            length_inv = (length == 0 ? 0 : length.inversed());
                            is_length_non_zero = length == 0 ? 0 : 1;
                        }
                        allocate(dest_high, 39, 0);
                        allocate(source_high, 40, 0);
                        allocate(dest_offset, 32, 0);
                        allocate(offset, 33, 0);
                        allocate(length, 34, 0);
                        allocate(current_mem, 35, 0);
                        allocate(next_mem, 36, 0);
                        allocate(S, 37, 0);
                        allocate(length_inv, 38, 0);
                        allocate(is_length_non_zero, 0, 0);

                        constrain(is_length_non_zero * dest_high);
                        constrain(is_length_non_zero * source_high);

                        // Length_inv is correct
                        constrain(length * (length * length_inv - 1));
                        constrain(length_inv * (length * length_inv - 1));
                        constrain(is_length_non_zero - length * length_inv);

                        // Memory expansion correctness
                        zkevm_common::constrain_bounded_memory_max(context_object, current_mem,
                                                                   is_length_non_zero * (dest_offset + length),
                                                                   next_mem, S, 0, 1);

                        std::vector<std::size_t> word_size_lookup_area = {32, 33, 34};

                        context_type word_size_ct = context_object.subcontext(word_size_lookup_area, 1, 1);

                        const TYPE memory_expansion_cost =
                                zkevm_common::memory_expansion_from_bytes<Memory_Cost>(
                                    context_object, current_mem, next_mem).first;
                        Word_Size minimum_word = Word_Size(word_size_ct, length);

                        if constexpr (stage == GenerationStage::constraints) {
                            zkevm_common::constrain_copy_transition(context_object, current_state, minimum_word.size,
                                                                    memory_expansion_cost);
                            constrain(current_state.memory_size(0) - current_mem);
                            constrain(current_state.memory_size_next() - next_mem);
                            constrain(current_state.rw_counter_next() - current_state.rw_counter(0) - 3 -
                                      2 * length); // rw_counter transition
                            lookup(rw_table<FieldType, stage>::stack_lookup(current_state.call_id(0),
                                                                            current_state.stack_size(0) - 1,
                                                                            current_state.rw_counter(0),
                                                                            TYPE(0), // is_write
                                                                            dest_high,
                                                                            dest_offset),
                                   "zkevm_rw");
                            lookup(rw_table<FieldType, stage>::stack_lookup(current_state.call_id(0),
                                                                            current_state.stack_size(0) - 2,
                                                                            current_state.rw_counter(0) + 1,
                                                                            TYPE(0), // is_write
                                                                            source_high,
                                                                            offset),
                                   "zkevm_rw");
                            lookup(rw_table<FieldType, stage>::stack_lookup(current_state.call_id(0),
                                                                            current_state.stack_size(0) - 3,
                                                                            current_state.rw_counter(0) + 2,
                                                                            TYPE(0), // is_write
                                                                            TYPE(0),
                                                                            length),
                                   "zkevm_rw");
                            // Lookup to copy table only if length != 0
                            lookup({
                                       is_length_non_zero, // is_first
                                       TYPE(0), // is_write
                                       is_length_non_zero * TYPE(copy_op_to_num(copy_operand_type::calldata)),
                                       // cp_type
                                       TYPE(0), // id_hi
                                       is_length_non_zero * current_state.call_id(0), // id_lo
                                       is_length_non_zero * offset, // counter_1
                                       is_length_non_zero * (current_state.rw_counter(0) + 3), // counter_2
                                       length
                                   },
                                   "zkevm_copy");
                            lookup({
                                       is_length_non_zero, // is_first
                                       is_length_non_zero, // is_write
                                       is_length_non_zero * TYPE(copy_op_to_num(copy_operand_type::memory)), // cp_type
                                       TYPE(0), // id_hi
                                       is_length_non_zero * current_state.call_id(0), // id_lo
                                       is_length_non_zero * dest_offset, // counter_1
                                       is_length_non_zero * (current_state.rw_counter(0) + length + 3), // counter_2
                                       length
                                   },
                                   "zkevm_copy");
                        }
                    }
                };

                template<typename FieldType>
                class zkevm_calldatacopy_operation
                        : public zkevm_common::component_opcode<opcode_abstract<FieldType>, zkevm_calldatacopy_bbf, 2> {
                };
            }
        }
    }
} // namespace nil::blueprint::bbf::zkevm_big_field
