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
#include <nil/blueprint/zkevm_bbf/big_field/subcomponents/memory_cost.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/subcomponents/word_size.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/subcomponents/rw_table.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/subcomponents/codecopy_spans.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/abstract_opcode.hpp>

namespace nil {
    namespace blueprint {
        namespace bbf {
            namespace zkevm_big_field {
                template<typename FieldType, GenerationStage stage>
                class zkevm_codecopy_bbf : generic_component<FieldType, stage> {
                    using typename generic_component<FieldType, stage>::context_type;
                    using generic_component<FieldType, stage>::allocate;
                    using generic_component<FieldType, stage>::copy_constrain;
                    using generic_component<FieldType, stage>::constrain;
                    using generic_component<FieldType, stage>::lookup;
                    using generic_component<FieldType, stage>::lookup_table;

                public:
                    using typename generic_component<FieldType, stage>::TYPE;

                    zkevm_codecopy_bbf(context_type &context_object,
                                       const opcode_input_type<FieldType, stage> &current_state) : generic_component<
                        FieldType, stage>(context_object, false) {
                        using Word_Size = typename zkevm_big_field::word_size<FieldType, stage>;
                        using Memory_Cost = typename zkevm_big_field::memory_cost<FieldType, stage>;

                        TYPE dest_offset, offset, length, current_mem, next_mem, S, length_inv, is_length_non_zero,
                                dest_high;

                        if constexpr (stage == GenerationStage::assignment) {
                            dest_offset = w_lo<FieldType>(current_state.stack_top());
                            dest_high = w_hi<FieldType>(current_state.stack_top());
                            offset = w_lo<FieldType>(current_state.stack_top(1));
                            length = w_lo<FieldType>(current_state.stack_top(2));
                            current_mem = current_state.memory_size();
                            next_mem = length.is_zero() ? current_mem : std::max(dest_offset + length, current_mem);
                            S = next_mem > current_mem;
                            length_inv = length == 0 ? 0 : length.inversed();
                            is_length_non_zero = length == 0 ? 0 : 1;
                        }
                        allocate(dest_high, 40, 0);
                        allocate(dest_offset, 32, 0);
                        allocate(offset, 33, 0);
                        allocate(length, 34, 0);
                        allocate(current_mem, 35, 0);
                        allocate(next_mem, 36, 0);
                        allocate(S, 37, 0);
                        allocate(length_inv, 38, 0);
                        allocate(is_length_non_zero, 0, 0);

                        constrain(is_length_non_zero * dest_high);
                        constrain(is_length_non_zero - length_inv * length);
                        constrain(length_inv * (1 - is_length_non_zero));
                        constrain(length * (1 - is_length_non_zero));

                        zkevm_common::constrain_bounded_memory_max(context_object, current_mem,
                                                                   is_length_non_zero * (dest_offset + length),
                                                                   next_mem, S, 0, 1);

                        std::vector<std::size_t> word_size_lookup_area = {32, 33, 34};

                        context_type word_size_ct = context_object.subcontext(word_size_lookup_area, 1, 1);

                        const TYPE memory_expansion_cost =
                                zkevm_common::memory_expansion_from_bytes<Memory_Cost>(
                                    context_object, current_mem, next_mem).first;

                        Word_Size minimum_word = Word_Size(word_size_ct, length);

                        const codecopy_spans<FieldType, stage> spans(context_object, current_state, offset, length);
                        if constexpr (stage == GenerationStage::constraints) {
                            zkevm_common::constrain_copy_transition(context_object, current_state, minimum_word.size,
                                                                    memory_expansion_cost);
                            constrain(current_state.memory_size(0) - current_mem);
                            constrain(current_state.memory_size_next() - next_mem);
                            constrain(current_state.rw_counter_next() - current_state.rw_counter(0) - 3 - length);
                            // rw_counter transition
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
                                                                            spans.source_high,
                                                                            offset),
                                   "zkevm_rw");
                            lookup(rw_table<FieldType, stage>::stack_lookup(current_state.call_id(0),
                                                                            current_state.stack_size(0) - 3,
                                                                            current_state.rw_counter(0) + 2,
                                                                            TYPE(0), // is_write
                                                                            TYPE(0),
                                                                            length),
                                   "zkevm_rw");
                            const auto hash_hi = current_state.bytecode_hash_hi(0), hash_lo = current_state.
                                    bytecode_hash_lo(0);
                            lookup({TYPE(0), TYPE(0), spans.code_size, TYPE(0), hash_hi, hash_lo}, "zkevm_bytecode");
                            const auto &code = spans.has_code, &zero = spans.has_zero;
                            const auto call = current_state.call_id(0), first_write = current_state.rw_counter(0) + 3;
                            const TYPE memory(copy_op_to_num(copy_operand_type::memory));
                            lookup({
                                       code, TYPE(0), code * copy_op_to_num(copy_operand_type::bytecode),
                                       code * hash_hi,
                                       code * hash_lo, code * offset, TYPE(0), spans.data_length
                                   },
                                   "zkevm_copy");
                            lookup({
                                       code, code, code * memory, TYPE(0), code * call, code * dest_offset,
                                       code * first_write,
                                       spans.data_length
                                   },
                                   "zkevm_copy");
                            lookup({
                                       zero, TYPE(0), zero * copy_op_to_num(copy_operand_type::zero), TYPE(0), TYPE(0),
                                       TYPE(0),
                                       TYPE(0), spans.zero_length
                                   },
                                   "zkevm_copy");
                            lookup({
                                       zero, zero, zero * memory, TYPE(0), zero * call,
                                       zero * (dest_offset + spans.data_length),
                                       zero * (first_write + spans.data_length), spans.zero_length
                                   },
                                   "zkevm_copy");
                        }
                    }
                };

                template<typename FieldType>
                class zkevm_codecopy_operation
                        : public zkevm_common::component_opcode<opcode_abstract<FieldType>, zkevm_codecopy_bbf, 2> {
                };
            }
        }
    }
} // namespace nil::blueprint::bbf::zkevm_big_field
