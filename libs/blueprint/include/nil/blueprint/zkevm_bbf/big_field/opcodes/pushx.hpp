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

#include <nil/blueprint/zkevm_bbf/opcodes/stack_operations.hpp>
#include <nil/blueprint/zkevm_bbf/opcodes/data_context.hpp>

#include <numeric>
#include <algorithm>

#include <nil/blueprint/zkevm_bbf/big_field/opcodes/abstract_opcode.hpp>

namespace nil {
    namespace blueprint {
        namespace bbf {
            namespace zkevm_big_field {
                template<typename FieldType, GenerationStage stage>
                class zkevm_pushx_bbf : generic_component<FieldType, stage> {
                    using typename generic_component<FieldType, stage>::context_type;
                    using generic_component<FieldType, stage>::allocate;
                    using generic_component<FieldType, stage>::copy_constrain;
                    using generic_component<FieldType, stage>::constrain;
                    using generic_component<FieldType, stage>::lookup;
                    using generic_component<FieldType, stage>::lookup_table;

                public:
                    using typename generic_component<FieldType, stage>::TYPE;

                    zkevm_pushx_bbf(context_type &context_object,
                                    const opcode_input_type<FieldType, stage> &current_state,
                                    std::size_t x) : generic_component<FieldType, stage>(context_object, false) {
                        std::vector<TYPE> A_bytes(32);
                        if constexpr (stage == GenerationStage::assignment) {
                            zkevm_common::assign_word_bytes(A_bytes, current_state.additional_input());
                        }
                        zkevm_common::allocate_word_bytes(context_object, A_bytes, 0);
                        if constexpr (stage == GenerationStage::constraints) {
                            zkevm_common::constrain_push(context_object, current_state, x);
                            auto A_128 = chunks8_to_chunks128<TYPE>(A_bytes);
                            std::vector<TYPE> tmp;
                            tmp = rw_table<FieldType, stage>::stack_lookup(current_state.call_id(0),
                                                                           current_state.stack_size(0),
                                                                           current_state.rw_counter(0),
                                                                           TYPE(1), // is_write
                                                                           A_128.first,
                                                                           A_128.second);
                            lookup(tmp, "zkevm_rw");
                            for (std::size_t i = 0; i < 32 - x; i++) {
                                constrain(A_bytes[i]);
                            }
                            for (std::size_t j = 32 - x; j < 32; j++) {
                                if (j < 16) {
                                    tmp = {
                                        TYPE(1), current_state.pc(0) + j - (32 - x) + 1, A_bytes[j],
                                        TYPE(0), current_state.bytecode_hash_hi(0), current_state.bytecode_hash_lo(0)
                                    };
                                } else {
                                    tmp = {
                                        TYPE(1), current_state.pc(1) + j - (32 - x) + 1, A_bytes[j],
                                        TYPE(0), current_state.bytecode_hash_hi(1), current_state.bytecode_hash_lo(1)
                                    };
                                }
                                // TODO(oclaw): bytecode check is to be adjusted between nil and placeholder
                                // https://github.com/NilFoundation/placeholder/issues/205
                                lookup(tmp, "zkevm_bytecode");
                            }
                        }
                    }
                };

                template<typename FieldType>
                class zkevm_pushx_operation
                        : public zkevm_common::indexed_stack_operation<opcode_abstract<FieldType>, zkevm_pushx_bbf> {
                    using base = zkevm_common::indexed_stack_operation<opcode_abstract<FieldType>, zkevm_pushx_bbf>;

                public:
                    using base::base;

                    std::size_t rows_amount() override {
                        return 2;
                    }
                };
            }
        }
    }
} // namespace nil::blueprint::bbf::zkevm_big_field
