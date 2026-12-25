//---------------------------------------------------------------------------//
// Copyright (c) 2024 Antoine Cyr <antoinecyr@nil.foundation>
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

#include <nil/blueprint/zkevm_bbf/opcodes/one_row.hpp>
#include <nil/blueprint/zkevm_bbf/opcodes/memory_access.hpp>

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
                class zkevm_mcopy_bbf : generic_component<FieldType, stage> {
                    using typename generic_component<FieldType, stage>::context_type;
                    using generic_component<FieldType, stage>::allocate;
                    using generic_component<FieldType, stage>::copy_constrain;
                    using generic_component<FieldType, stage>::constrain;
                    using generic_component<FieldType, stage>::lookup;
                    using generic_component<FieldType, stage>::lookup_table;

                public:
                    using typename generic_component<FieldType, stage>::TYPE;

                    zkevm_mcopy_bbf(context_type &context_object,
                                    const opcode_input_type<FieldType, stage> &current_state) : generic_component<
                        FieldType, stage>(context_object, false) {
                        using Word_Size = typename zkevm_big_field::word_size<FieldType, stage>;
                        using Memory_Cost = typename zkevm_big_field::memory_cost<FieldType, stage>;

                        TYPE destOffset, offset, maxOffset, length, current_mem, next_mem, S, M, has_data,
                                length_inverse,
                                source_high, dest_high;

                        // In other copy operation, memory is expanded if
                        // destOffset + length > current_memory

                        // In MCOPY, memory can also be extended if
                        // offset + length > current_memory

                        if constexpr (stage == GenerationStage::assignment) {
                            destOffset = w_lo<FieldType>(current_state.stack_top());
                            offset = w_lo<FieldType>(current_state.stack_top(1));
                            length = w_lo<FieldType>(current_state.stack_top(2));
                            current_mem = current_state.memory_size();
                            source_high = w_hi<FieldType>(current_state.stack_top(1));
                            dest_high = w_hi<FieldType>(current_state.stack_top());
                            has_data = !length.is_zero();
                            length_inverse = length.is_zero() ? TYPE(0) : length.inversed();
                            maxOffset = length.is_zero() ? TYPE(0) : std::max(destOffset, offset);
                            next_mem = length.is_zero() ? current_mem : std::max(maxOffset + length, current_mem);
                            S = next_mem > current_mem;
                            M = !length.is_zero() && destOffset > offset;
                        }
                        allocate(destOffset, 32, 0);
                        allocate(offset, 33, 0);
                        allocate(length, 34, 0);
                        allocate(maxOffset, 35, 0);
                        allocate(current_mem, 36, 0);
                        allocate(next_mem, 37, 0);
                        allocate(S, 38, 0);
                        allocate(M, 39, 0);

                        allocate(source_high, 37, 1);
                        allocate(dest_high, 38, 1);
                        allocate(has_data, 40, 0);
                        constrain(has_data * source_high);
                        constrain(has_data * dest_high);
                        allocate(length_inverse, 41, 0);
                        constrain(has_data - length * length_inverse);
                        constrain(length * (1 - has_data));
                        zkevm_common::constrain_bounded_memory_max(context_object, has_data * offset,
                                                                   has_data * destOffset,
                                                                   maxOffset, M, 0, 0);
                        zkevm_common::constrain_bounded_memory_max(context_object, current_mem, maxOffset + length,
                                                                   next_mem, S, 0,
                                                                   6);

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
                            std::vector<TYPE> tmp;
                            tmp = rw_table<FieldType, stage>::stack_lookup(current_state.call_id(0),
                                                                           current_state.stack_size(0) - 1,
                                                                           current_state.rw_counter(0),
                                                                           TYPE(0), // is_write
                                                                           dest_high,
                                                                           destOffset);
                            lookup(tmp, "zkevm_rw");
                            tmp = rw_table<FieldType, stage>::stack_lookup(current_state.call_id(0),
                                                                           current_state.stack_size(0) - 2,
                                                                           current_state.rw_counter(0) + 1,
                                                                           TYPE(0), // is_write
                                                                           source_high,
                                                                           offset);
                            lookup(tmp, "zkevm_rw");
                            tmp = rw_table<FieldType, stage>::stack_lookup(current_state.call_id(0),
                                                                           current_state.stack_size(0) - 3,
                                                                           current_state.rw_counter(0) + 2,
                                                                           TYPE(0), // is_write
                                                                           TYPE(0),
                                                                           length);
                            lookup(tmp, "zkevm_rw");
                            const TYPE memory_type(copy_op_to_num(copy_operand_type::memory));
                            const auto call = current_state.call_id(0);
                            const auto first_read = current_state.rw_counter(0) + 3;
                            lookup({
                                       has_data, TYPE(0), has_data * memory_type, TYPE(0), has_data * call,
                                       has_data * offset,
                                       has_data * first_read, length
                                   },
                                   "zkevm_copy");
                            lookup({
                                       has_data, has_data, has_data * memory_type, TYPE(0), has_data * call,
                                       has_data * destOffset,
                                       has_data * (first_read + length), length
                                   },
                                   "zkevm_copy");
                        }
                    }
                };

                template<typename FieldType>
                class zkevm_mcopy_operation
                        : public zkevm_common::component_opcode<opcode_abstract<FieldType>, zkevm_mcopy_bbf, 2> {
                };
            }
        }
    }
} // namespace nil::blueprint::bbf::zkevm_big_field
