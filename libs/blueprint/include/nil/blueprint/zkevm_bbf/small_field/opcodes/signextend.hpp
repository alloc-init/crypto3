//---------------------------------------------------------------------------//
// Copyright (c) 2025 Alexey Yashunsky <a.yashunsky@nil.foundation>
// Copyright (c) 2024 Antoine Cyr <antoine.cyr@nil.foundation>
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

#include <nil/blueprint/zkevm_bbf/opcodes/workspace.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/abstract_opcode.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/rw_256.hpp>
#include <nil/blueprint/zkevm_bbf/opcodes/signextend.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename FieldType, GenerationStage stage>
    class zkevm_signextend_bbf : public generic_component<FieldType, stage> {
        using base = generic_component<FieldType, stage>;
        using base::lookup;

    public:
        using typename base::context_type;
        using typename base::TYPE;

        zkevm_signextend_bbf(context_type &context, const opcode_input_type<FieldType, stage> &current_state) :
            base(context, false) {
            zkevm_common::signextend_kernel<FieldType, stage, opcode_workspace::u16_columns> kernel(context,
                                                                                                    current_state);
            if constexpr (stage == GenerationStage::constraints) {
                using RwTable = rw_256_table<FieldType, stage>;
                lookup(RwTable::stack_16_bit_lookup_reversed(current_state.call_id(1),
                                                             current_state.stack_size(1) - 1,
                                                             current_state.rw_counter(1),
                                                             TYPE(0),    // is_write
                                                             kernel.index_chunks),
                       "zkevm_rw_256");

                lookup(RwTable::stack_16_bit_lookup_reversed(current_state.call_id(1),
                                                             current_state.stack_size(1) - 2,
                                                             current_state.rw_counter(1) + 1,
                                                             TYPE(0),    // is_write
                                                             kernel.value_chunks),
                       "zkevm_rw_256");

                lookup(RwTable::stack_16_bit_lookup_reversed(current_state.call_id(1),
                                                             current_state.stack_size(1) - 2,
                                                             current_state.rw_counter(1) + 2,
                                                             TYPE(1),    // is_write
                                                             kernel.result_chunks),
                       "zkevm_rw_256");
            }
        }
    };

    template<typename FieldType>
    class zkevm_signextend_operation : public opcode_abstract<FieldType> {
    public:
        virtual void
            fill_context(typename generic_component<FieldType, GenerationStage::assignment>::context_type &context,
                         const opcode_input_type<FieldType, GenerationStage::assignment> &current_state) override {
            zkevm_signextend_bbf<FieldType, GenerationStage::assignment> bbf_obj(context, current_state);
        }

        virtual void
            fill_context(typename generic_component<FieldType, GenerationStage::constraints>::context_type &context,
                         const opcode_input_type<FieldType, GenerationStage::constraints> &current_state) override {
            zkevm_signextend_bbf<FieldType, GenerationStage::constraints> bbf_obj(context, current_state);
        }

        virtual std::size_t rows_amount() override {
            return 2;
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_small_field
