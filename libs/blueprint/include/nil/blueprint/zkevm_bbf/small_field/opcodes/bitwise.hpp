//---------------------------------------------------------------------------//
// Copyright (c) 2024 Alexey Yashunsky <a.yashunsky@nil.foundation>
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

#include <nil/blueprint/zkevm_bbf/opcodes/arithmetic_bitwise.hpp>

#include <algorithm>
#include <numeric>

#include <nil/blueprint/zkevm_bbf/small_field/opcodes/abstract_opcode.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    using zkevm_common::bitwise_type;
    using enum zkevm_common::bitwise_type;

    /*
     *  Opcode: 0x16 AND, 0x17 OR, 0x18 XOR
     *  Description: Bitwise operations (AND, OR, XOR)
     *  GAS: 3
     *  PC: +1
     *  Memory: Unchanged
     *  Stack Input: a, b
     *  Stack Output: a & b / a | b / a ^ b
     *  Stack Read  Lookup: a, b
     *  Stack Write Lookup: a & b / a | b / a ^ b
     *  rw_counter: +3
     */
    template<typename FieldType, GenerationStage stage>
    class zkevm_bitwise_bbf : generic_component<FieldType, stage> {
        using typename generic_component<FieldType, stage>::context_type;
        using generic_component<FieldType, stage>::allocate;
        using generic_component<FieldType, stage>::copy_constrain;
        using generic_component<FieldType, stage>::constrain;
        using generic_component<FieldType, stage>::lookup;
        using generic_component<FieldType, stage>::lookup_table;

    public:
        using typename generic_component<FieldType, stage>::TYPE;

        zkevm_bitwise_bbf(context_type &context_object,
                          const opcode_input_type<FieldType, stage> &current_state,
                          bitwise_type bitwise_operation) : generic_component<FieldType, stage>(context_object, false) {
            zkevm_common::bitwise_bytes<FieldType, stage> bytes(context_object, current_state);
            std::array<TYPE, 16> A16 {}, B16 {}, AND16 {}, XOR16 {}, OR16 {};
            if constexpr (stage == GenerationStage::assignment) {
                for (std::size_t i = 0; i < 16; ++i) {
                    A16[i] = 256 * bytes.lhs[2 * i] + bytes.lhs[2 * i + 1];
                    B16[i] = 256 * bytes.rhs[2 * i] + bytes.rhs[2 * i + 1];
                    AND16[i] = 256 * bytes.and_result[2 * i] + bytes.and_result[2 * i + 1];
                    XOR16[i] = 256 * bytes.xor_result[2 * i] + bytes.xor_result[2 * i + 1];
                }
            }
            for (std::size_t i = 0; i < 8; i++) {
                allocate(A16[i], 32 + i, 0);
                allocate(A16[i + 8], 32 + i, 2);
                allocate(B16[i], 32 + i + 8, 0);
                allocate(B16[i + 8], 32 + i + 8, 2);
                allocate(AND16[i], 32 + i, 1);
                allocate(AND16[i + 8], 32 + i, 3);
                allocate(XOR16[i], 32 + i + 8, 1);
                allocate(XOR16[i + 8], 32 + i + 8, 3);
            }
            for (std::size_t i = 0; i < 16; i++) {
                OR16[i] = AND16[i] + XOR16[i];
            }

            for (std::size_t i = 0; i < 16; i++) {
                constrain(A16[i] - (bytes.lhs[i * 2] * 256 + (bytes.lhs[i * 2 + 1])));
                constrain(B16[i] - (bytes.rhs[i * 2] * 256 + (bytes.rhs[i * 2 + 1])));
                constrain(AND16[i] - (bytes.and_result[i * 2] * 256 + (bytes.and_result[i * 2 + 1])));
                constrain(XOR16[i] - (bytes.xor_result[i * 2] * 256 + (bytes.xor_result[i * 2 + 1])));
            }

            if constexpr (stage == GenerationStage::constraints) {
                zkevm_common::arithmetic_transition(context_object, current_state, 3,
                                                    zkevm_common::bitwise_opcode(bitwise_operation));

                lookup(rw_256_table<FieldType, stage>::stack_16_bit_lookup(
                           current_state.call_id(1), current_state.stack_size(1) - 1, current_state.rw_counter(1),
                           TYPE(0),    // is_write
                           A16),
                       "zkevm_rw_256");

                lookup(rw_256_table<FieldType, stage>::stack_16_bit_lookup(
                           current_state.call_id(1), current_state.stack_size(1) - 2, current_state.rw_counter(1) + 1,
                           TYPE(0),    // is_write
                           B16),
                       "zkevm_rw_256");

                switch (bitwise_operation) {
                    case B_AND:
                        lookup(rw_256_table<FieldType, stage>::stack_16_bit_lookup(current_state.call_id(1),
                                                                                   current_state.stack_size(1) - 2,
                                                                                   current_state.rw_counter(1) + 2,
                                                                                   TYPE(1),    // is_write
                                                                                   AND16),
                               "zkevm_rw_256");
                        break;
                    case B_OR:
                        lookup(rw_256_table<FieldType, stage>::stack_16_bit_lookup(current_state.call_id(1),
                                                                                   current_state.stack_size(1) - 2,
                                                                                   current_state.rw_counter(1) + 2,
                                                                                   TYPE(1),    // is_write
                                                                                   OR16),
                               "zkevm_rw_256");
                        break;
                    case B_XOR:
                        lookup(rw_256_table<FieldType, stage>::stack_16_bit_lookup(current_state.call_id(1),
                                                                                   current_state.stack_size(1) - 2,
                                                                                   current_state.rw_counter(1) + 2,
                                                                                   TYPE(1),    // is_write
                                                                                   XOR16),
                               "zkevm_rw_256");
                        break;
                }
            }
        }
    };

    template<typename FieldType>
    using zkevm_bitwise_operation =
        zkevm_common::mode_component_opcode<opcode_abstract<FieldType>, zkevm_bitwise_bbf, 4, bitwise_type>;
}    // namespace nil::blueprint::bbf::zkevm_small_field
