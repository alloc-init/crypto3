//---------------------------------------------------------------------------//
// Copyright (c) 2024 Dmitrii Tabalin <d.tabalin@nil.foundation>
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
#include <nil/blueprint/zkevm_bbf/opcodes/arithmetic_words.hpp>
#include <nil/blueprint/zkevm_bbf/opcodes/arithmetic_transition.hpp>

#include <numeric>
#include <algorithm>

#include <nil/blueprint/zkevm_bbf/big_field/opcodes/abstract_opcode.hpp>

namespace nil {
    namespace blueprint {
        namespace bbf {
            namespace zkevm_big_field {
                template<typename FieldType, GenerationStage stage>
                class zkevm_add_sub_bbf : generic_component<FieldType, stage> {
                    using typename generic_component<FieldType, stage>::context_type;
                    using generic_component<FieldType, stage>::allocate;
                    using generic_component<FieldType, stage>::copy_constrain;
                    using generic_component<FieldType, stage>::constrain;
                    using generic_component<FieldType, stage>::lookup;
                    using generic_component<FieldType, stage>::lookup_table;

                public:
                    using typename generic_component<FieldType, stage>::TYPE;

                    zkevm_add_sub_bbf(context_type &context_object,
                                      const opcode_input_type<FieldType, stage> &current_state,
                                      bool is_add) : generic_component<FieldType, stage>(context_object, false) {
                        zkevm_word_type two_128 = zkevm_word_type(1) << 128;

                        std::vector<TYPE> A(16);
                        std::vector<TYPE> B(16);
                        std::vector<TYPE> S(16); // S = A+B
                        TYPE carry0;
                        TYPE carry1;

                        if constexpr (stage == GenerationStage::assignment) {
                            const auto words =
                                    zkevm_common::addition_relation(current_state.stack_top(),
                                                                    current_state.stack_top(1), is_add);
                            const auto lhs = w_to_16(words.lhs), rhs = w_to_16(words.rhs), sum = w_to_16(words.sum);
                            std::copy(lhs.begin(), lhs.end(), A.begin());
                            std::copy(rhs.begin(), rhs.end(), B.begin());
                            std::copy(sum.begin(), sum.end(), S.begin());
                            auto A_128 = chunks16_to_chunks128<TYPE>(A);
                            auto B_128 = chunks16_to_chunks128<TYPE>(B);
                            auto S_128 = chunks16_to_chunks128<TYPE>(S);
                            carry0 = (A_128.second + B_128.second >= two_128);
                            carry1 = (A_128.first + B_128.first + carry0 >= two_128);
                        }
                        for (std::size_t i = 0; i < 16; i++) {
                            allocate(A[i], i, 0);
                            allocate(B[i], i + 16, 0);
                            allocate(S[i], i, 1);
                        }
                        allocate(carry0, 32, 0);
                        allocate(carry1, 33, 0);
                        auto A_128 = chunks16_to_chunks128<TYPE>(A);
                        auto B_128 = chunks16_to_chunks128<TYPE>(B);
                        auto S_128 = chunks16_to_chunks128<TYPE>(S);
                        constrain(carry0 * (carry0 - 1));
                        constrain(carry1 * (carry1 - 1));
                        constrain(A_128.second + B_128.second - carry0 * two_128 - S_128.second);
                        constrain(A_128.first + B_128.first + carry0 - carry1 * two_128 - S_128.first);
                        if constexpr (stage == GenerationStage::constraints) {
                            zkevm_common::arithmetic_transition(context_object, current_state, 1,
                                                                is_add ? zkevm_opcode::ADD : zkevm_opcode::SUB);
                            std::vector<TYPE> tmp;
                            tmp = rw_table<FieldType, stage>::stack_lookup(current_state.call_id(1),
                                                                           current_state.stack_size(1) - 1,
                                                                           current_state.rw_counter(1),
                                                                           TYPE(0), // is_write
                                                                           is_add ? A_128.first : S_128.first,
                                                                           is_add ? A_128.second : S_128.second);
                            lookup(tmp, "zkevm_rw");
                            tmp = rw_table<FieldType, stage>::stack_lookup(current_state.call_id(1),
                                                                           current_state.stack_size(1) - 2,
                                                                           current_state.rw_counter(1) + 1,
                                                                           TYPE(0), // is_write
                                                                           B_128.first,
                                                                           B_128.second);
                            lookup(tmp, "zkevm_rw");
                            tmp = rw_table<FieldType, stage>::stack_lookup(current_state.call_id(1),
                                                                           current_state.stack_size(1) - 2,
                                                                           current_state.rw_counter(1) + 2,
                                                                           TYPE(1), // is_write
                                                                           is_add ? S_128.first : A_128.first,
                                                                           is_add ? S_128.second : A_128.second);
                            lookup(tmp, "zkevm_rw");
                        }
                    }
                };

                template<typename FieldType>
                using zkevm_add_sub_operation =
                zkevm_common::mode_component_opcode<opcode_abstract<FieldType>, zkevm_add_sub_bbf, 2, bool>;
            }
        }
    }
} // namespace nil::blueprint::bbf::zkevm_big_field
