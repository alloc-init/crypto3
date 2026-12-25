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

#include <numeric>
#include <algorithm>

#include <nil/blueprint/zkevm_bbf/big_field/opcodes/abstract_opcode.hpp>

namespace nil {
    namespace blueprint {
        namespace bbf {
            namespace zkevm_big_field {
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
                                      bitwise_type bitwise_operation) : generic_component<FieldType, stage>(
                        context_object, false) {
                        zkevm_common::bitwise_bytes<FieldType, stage> bytes(context_object, current_state);
                        // combine 8-bit chunks to make 128-bit chunks
                        auto A_128 = chunks8_to_chunks128(bytes.lhs); // 128-bit chunks of a
                        auto B_128 = chunks8_to_chunks128(bytes.rhs); // 128-bit chunks of b
                        auto AND_128 = chunks8_to_chunks128(bytes.and_result); // 128-bit chunks of a&b
                        auto XOR_128 = chunks8_to_chunks128(bytes.xor_result); // 128-bit chunks of a^b

                        allocate(A_128.first, 32, 0);
                        allocate(A_128.second, 32, 2);
                        allocate(B_128.first, 33, 0);
                        allocate(B_128.second, 33, 2);
                        allocate(AND_128.first, 34, 0);
                        allocate(AND_128.second, 34, 2);
                        allocate(XOR_128.first, 35, 0);
                        allocate(XOR_128.second, 35, 2);

                        TYPE OR0 = AND_128.first + XOR_128.first; // 128-bit chunks of a|b
                        TYPE OR1 = AND_128.second + XOR_128.second; // 128-bit chuns of a|b

                        allocate(OR0, 36, 0); // implicit constraint OR0 - (AND_128.first + XOR_128.first)
                        allocate(OR1, 36, 2); // implicit constraint OR1 - (AND_128.second + XOR_128.second)

                        // std::cout << "\tA = "<< std::hex << A0 << " " << A1 << std::endl;
                        // std::cout << "\tB = "<< std::hex << B0 << " " << B1 << std::endl;
                        // std::cout << "\tAND = "<< std::hex << AND0 << " " << AND1 << std::endl;
                        // std::cout << "\tOR = "<< std::hex << OR0 << " " << OR1 << std::endl;
                        // std::cout << "\tXOR = "<< std::hex << XOR0 << " " << XOR1 << std::endl;
                        if constexpr (stage == GenerationStage::constraints) {
                            zkevm_common::arithmetic_transition(context_object, current_state, 3,
                                                                zkevm_common::bitwise_opcode(bitwise_operation));

                            lookup(rw_table<FieldType, stage>::stack_lookup(current_state.call_id(1),
                                                                            current_state.stack_size(1) - 1,
                                                                            current_state.rw_counter(1),
                                                                            TYPE(0), // is_write
                                                                            A_128.first, // high bits of a
                                                                            A_128.second // low bits of a
                                   ),
                                   "zkevm_rw");

                            lookup(rw_table<FieldType, stage>::stack_lookup(current_state.call_id(1),
                                                                            current_state.stack_size(1) - 2,
                                                                            current_state.rw_counter(1) + 1,
                                                                            TYPE(0), // is_write
                                                                            B_128.first, // high bits of b
                                                                            B_128.second // low bits of b
                                   ),
                                   "zkevm_rw");

                            switch (bitwise_operation) {
                                case B_AND:
                                    lookup(rw_table<FieldType, stage>::stack_lookup(current_state.call_id(1),
                                               current_state.stack_size(1) - 2,
                                               current_state.rw_counter(1) + 2,
                                               TYPE(1), // is_write
                                               AND_128.first, // high bits of a&b
                                               AND_128.second // low bits of a&b
                                           ),
                                           "zkevm_rw");
                                    break;
                                case B_OR:
                                    lookup(rw_table<FieldType, stage>::stack_lookup(current_state.call_id(1),
                                               current_state.stack_size(1) - 2,
                                               current_state.rw_counter(1) + 2,
                                               TYPE(1), // is_write
                                               OR0, // high bits of a|b
                                               OR1 // low bits of a|b
                                           ),
                                           "zkevm_rw");
                                    break;
                                case B_XOR:
                                    lookup(rw_table<FieldType, stage>::stack_lookup(current_state.call_id(1),
                                               current_state.stack_size(1) - 2,
                                               current_state.rw_counter(1) + 2,
                                               TYPE(1), // is_write
                                               XOR_128.first, // high bits of a^b
                                               XOR_128.second // low bits of a^b
                                           ),
                                           "zkevm_rw");
                                    break;
                            }
                        }
                    }
                };

                template<typename FieldType>
                using zkevm_bitwise_operation =
                zkevm_common::mode_component_opcode<opcode_abstract<FieldType>, zkevm_bitwise_bbf, 4, bitwise_type>;
            }
        }
    }
} // namespace nil::blueprint::bbf::zkevm_big_field
