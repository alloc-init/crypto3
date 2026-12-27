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

#include <nil/blueprint/zkevm_bbf/small_field/opcodes/abstract_opcode.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename FieldType, GenerationStage stage>
    class zkevm_jumpi_bbf : generic_component<FieldType, stage> {
        using typename generic_component<FieldType, stage>::context_type;
        using generic_component<FieldType, stage>::allocate;
        using generic_component<FieldType, stage>::copy_constrain;
        using generic_component<FieldType, stage>::constrain;
        using generic_component<FieldType, stage>::lookup;
        using generic_component<FieldType, stage>::lookup_table;

    public:
        using typename generic_component<FieldType, stage>::TYPE;

        zkevm_jumpi_bbf(context_type &context_object, const opcode_input_type<FieldType, stage> &current_state) :
            generic_component<FieldType, stage>(context_object, false) {
            // ! Not finished
            // TODO: Current implementation does not process JUMP errors such as JUMP to non-JUMPDEST, e t.c.
            std::vector<TYPE> condition(16);
            std::vector<TYPE> addr_chunks(16);
            TYPE chunks_sum;
            TYPE chunks_sum_inv;
            TYPE is_jump;
            TYPE new_pc;
            if constexpr (stage == GenerationStage::assignment) {
                auto a_chunks = nil::blueprint::w_to_16(current_state.stack_top());
                std::copy(a_chunks.begin(), a_chunks.end(), addr_chunks.begin());
                zkevm_common::assign_jump_condition(current_state.stack_top(1), condition, chunks_sum, chunks_sum_inv,
                                                    is_jump);
            }
            TYPE chunks_sum_expr;
            for (std::size_t i = 0; i < 16; i++) {
                allocate(condition[i], i, 0);
                allocate(addr_chunks[i], i + 16, 0);
                chunks_sum_expr += condition[i];
            }
            allocate(is_jump, 32, 0);
            allocate(chunks_sum, 33, 0);
            allocate(chunks_sum_inv, 34, 0);

            constrain(chunks_sum_expr - chunks_sum);
            constrain(chunks_sum * (is_jump - 1));
            constrain(chunks_sum_inv * (is_jump - 1));
            constrain(is_jump - chunks_sum * chunks_sum_inv);
            if constexpr (stage == GenerationStage::constraints) {
                // Only a taken jump uses the 16-bit bytecode index.
                for (std::size_t i = 0; i + 1 < addr_chunks.size(); ++i) {
                    constrain(is_jump * addr_chunks[i]);
                }
                const auto &addr = addr_chunks.back();
                new_pc = is_jump * addr + (1 - is_jump) * (current_state.pc(0) + 1);

                zkevm_common::constrain_jump(context_object, current_state, new_pc, 10, 2);
                std::vector<TYPE> tmp;
                lookup(rw_256_table<FieldType, stage>::stack_16_bit_lookup(current_state.call_id(0),
                                                                           current_state.stack_size(0) - 1,
                                                                           current_state.rw_counter(0),
                                                                           TYPE(0),    // is_write
                                                                           addr_chunks),
                       "zkevm_rw_256");
                lookup(rw_256_table<FieldType, stage>::stack_16_bit_lookup(current_state.call_id(0),
                                                                           current_state.stack_size(0) - 2,
                                                                           current_state.rw_counter(0) + 1,
                                                                           TYPE(0),    // is_write
                                                                           condition),
                       "zkevm_rw_256");
                // JUMP may be done only to JUMPDEST destination
                lookup(
                    {
                        is_jump * TYPE(2),    // Bytecode byte row
                        is_jump * addr,
                        is_jump * 0x5b,       // JUMPDEST opcode
                        is_jump * TYPE(1),    // is_opcode = 1
                        is_jump * current_state.bytecode_id(0),
                    },
                    "zkevm_bytecode");
            }
        }
    };

    template<typename FieldType>
    class zkevm_jumpi_operation
        : public zkevm_common::component_opcode<opcode_abstract<FieldType>, zkevm_jumpi_bbf, 1> { };
}    // namespace nil::blueprint::bbf::zkevm_small_field
