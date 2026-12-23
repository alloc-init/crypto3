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
    class zkevm_jump_bbf : generic_component<FieldType, stage> {
        using typename generic_component<FieldType, stage>::context_type;
        using generic_component<FieldType, stage>::allocate;
        using generic_component<FieldType, stage>::copy_constrain;
        using generic_component<FieldType, stage>::constrain;
        using generic_component<FieldType, stage>::lookup;
        using generic_component<FieldType, stage>::lookup_table;

    public:
        using typename generic_component<FieldType, stage>::TYPE;

        zkevm_jump_bbf(context_type &context_object, const opcode_input_type<FieldType, stage> &current_state) :
            generic_component<FieldType, stage>(context_object, false) {
            // ! Not finished
            // TODO: Current implementation does not process JUMP errors such as JUMP to non-JUMPDEST, e t.c.
            std::array<TYPE, 16> addr_chunks;
            if constexpr (stage == GenerationStage::assignment) {
                auto a = nil::blueprint::w_to_16(current_state.stack_top());
                for (std::size_t i = 0; i < 16; i++) {
                    addr_chunks[i] = a[i];
                }
            }
            for (std::size_t i = 0; i < 16; i++) {
                allocate(addr_chunks[i], i, 0);
            }
            if constexpr (stage == GenerationStage::constraints) {
                // The bytecode lookup addresses a 16-bit index.
                for (std::size_t i = 0; i + 1 < addr_chunks.size(); ++i) {
                    constrain(addr_chunks[i]);
                }
                zkevm_common::constrain_jump(context_object, current_state, addr_chunks.back(), 8, 1);
                lookup(rw_256_table<FieldType, stage>::stack_16_bit_lookup(current_state.call_id(0),
                                                                           current_state.stack_size(0) - 1,
                                                                           current_state.rw_counter(0),
                                                                           TYPE(0),    // is_write
                                                                           addr_chunks),
                       "zkevm_rw_256");
                // JUMP may be done only to JUMPDEST destination
                lookup(
                    {
                        TYPE(2),    // Bytecode byte row
                        addr_chunks.back(),
                        0x5b,       // JUMPDEST opcode
                        TYPE(1),    // is_opcode = 1
                        current_state.bytecode_id(0),
                    },
                    "zkevm_bytecode");
            }
        }
    };

    template<typename FieldType>
    class zkevm_jump_operation : public zkevm_common::component_opcode<opcode_abstract<FieldType>, zkevm_jump_bbf, 1> {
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
        : public zkevm_common::one_row_opcode<opcode_abstract<FieldType>, zkevm_jumpdest_bbf> { };
}    // namespace nil::blueprint::bbf::zkevm_small_field
