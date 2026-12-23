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

#include <nil/blueprint/zkevm_bbf/opcodes/one_row.hpp>

#include <nil/blueprint/zkevm_bbf/small_field/opcodes/base_cost_stack_push.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/last_return_data.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename FieldType, GenerationStage stage>
    class zkevm_returndatasize_bbf : public generic_component<FieldType, stage> {
        using base = generic_component<FieldType, stage>;
        using typename base::context_type;

    public:
        using typename base::TYPE;

        zkevm_returndatasize_bbf(context_type &context, const opcode_input_type<FieldType, stage> &state) :
            base(context, false) {
            TYPE call_id {}, rw_counter {};
            if constexpr (stage == GenerationStage::assignment) {
                call_id = state.call_id();
                rw_counter = state.rw_counter();
            } else {
                call_id = state.call_id(0);
                rw_counter = state.rw_counter(0);
            }
            auto child_context = context.subcontext({5, 6, 7, 8, 9, 16}, 0, 1);
            const last_return_data<FieldType, stage> child(child_context, state, call_id, rw_counter);
            auto push_context = context.subcontext({0, 1, 2, 3, 4}, 0, 1);
            zkevm_base_cost_stack_push<FieldType, stage> push(push_context, state, child.size_word, 1);
        }
    };

    template<typename FieldType>
    class zkevm_returndatasize_operation
        : public zkevm_common::component_opcode<opcode_abstract<FieldType>, zkevm_returndatasize_bbf, 1> { };
}    // namespace nil::blueprint::bbf::zkevm_small_field
