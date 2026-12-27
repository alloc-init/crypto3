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

#include <nil/blueprint/zkevm_bbf/opcodes/halt.hpp>

#include <nil/blueprint/zkevm_bbf/big_field/opcodes/context_layout.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/memory_slice_layout.hpp>

namespace nil {
    namespace blueprint {
        namespace bbf {
            namespace zkevm_big_field {
                template<typename Field, GenerationStage Stage, bool Reverted = false>
                class zkevm_return_bbf : public generic_component<Field, Stage> {
                    using base = generic_component<Field, Stage>;
                    using layout = context_word_layout<Field, Stage>;
                    using memory = memory_slice_layout<Field, Stage>;
                    using range = zkevm_common::bounded_memory_range<Field, Stage, MAX_ZKEVM_MEMORY_SIZE>;

                public:
                    using typename base::TYPE;

                    zkevm_return_bbf(typename base::context_type &ctx,
                                     const opcode_input_type<Field, Stage> &state) : base(ctx, false) {
                        typename range::input_type input{};
                        zkevm_common::allocate_slice_words<Field, Stage>(*this, input, state);
                        auto dc = ctx.subcontext({34, 35, 36}, 0, 1);
                        const zkevm_common::frame_depth<Field, Stage> frame(dc, state);
                        auto rc = memory::range_context(ctx);
                        const range slice(rc, input);
                        TYPE current, after_pop, call, rw, count{};
                        if constexpr (Stage == GenerationStage::assignment) {
                            current = state.memory_size();
                            after_pop = TYPE(state.stack_size()) - 2;
                            call = state.call_id();
                            rw = state.rw_counter();
                        } else {
                            call = state.call_id(1);
                            rw = state.rw_counter(1);
                        }
                        this->allocate(current, 32, 0);
                        this->allocate(after_pop, 33, 0);
                        this->lookup(after_pop, "chunk_16_bits/full");
                        this->lookup(TYPE(1022) - after_pop, "chunk_16_bits/full");
                        if constexpr (Reverted) {
                            auto rollback_context = ctx.subcontext({16, 17, 37, 18, 19, 20}, 0, 1);
                            const zkevm_common::frame_rollback<Field, Stage, layout> rollback(
                                rollback_context, state, call, rw);
                            count = rollback.count;
                        }
                        const auto expansion = memory::template expand<false>(ctx, current, slice);
                        if constexpr (Stage == GenerationStage::constraints) {
                            zkevm_common::read_slice_words<layout>(*this, input, call, state.stack_size(1), rw);
                            zkevm_common::return_metadata < Reverted, layout > (
                                *this, call, frame.depth, input.stack_length);
                            const TYPE copy_rw = rw + 2 + count, enabled = slice.has_data;
                            this->lookup({
                                             enabled, TYPE(0),
                                             enabled * TYPE(copy_op_to_num(copy_operand_type::memory)), TYPE(0),
                                             enabled * call, enabled * slice.memory_offset, enabled * copy_rw,
                                             slice.length
                                         },
                                         "zkevm_copy");
                            this->lookup({
                                             enabled, enabled,
                                             enabled * TYPE(copy_op_to_num(copy_operand_type::returndata)), TYPE(0),
                                             enabled * call, TYPE(0), enabled * (copy_rw + slice.length), slice.length
                                         },
                                         "zkevm_copy");
                            this->constrain(state.stack_size(1) - after_pop - 2);
                            this->constrain(state.memory_size(1) - current);
                            this->constrain(state.gas(1) - state.gas_next() - expansion.cost);
                            this->constrain(state.rw_counter_next() - copy_rw - 2 * slice.length);
                            zkevm_common::finish_frame(ctx, state, 1, frame.nested, after_pop, expansion.next_size);
                            layout::preserve_code(*this, state);
                        }
                    }
                };

                template<typename Field, GenerationStage Stage>
                using successful_return = zkevm_return_bbf<Field, Stage, false>;

                template<typename Field>
                class zkevm_return_operation : public zkevm_common::component_opcode<opcode_abstract<Field>,
                            successful_return, 2> {
                };
            }
        }
    }
} // namespace nil::blueprint::bbf::zkevm_big_field
