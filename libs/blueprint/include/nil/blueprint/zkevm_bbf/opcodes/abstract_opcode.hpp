//---------------------------------------------------------------------------//
// Copyright (c) 2024 Elena Tatuzova   <e.tatuzova@nil.foundation>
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

#include <cstddef>
#include <type_traits>
#include <nil/blueprint/bbf/generic.hpp>
#include <nil/blueprint/zkevm_bbf/types/zkevm_state.hpp>

namespace nil::blueprint::bbf::zkevm_common {
    template<GenerationStage Stage, typename StateView>
    using opcode_input_type = std::conditional_t<Stage == GenerationStage::assignment, zkevm_state, StateView>;

    template<typename FieldType, typename StateView>
    class opcode_abstract {
    public:
        using field_type = FieldType;
        using state_view = StateView;

        virtual std::size_t rows_amount() = 0;
        virtual void
            fill_context(typename generic_component<FieldType, GenerationStage::assignment>::context_type &context,
                         const zkevm_state &state) = 0;
        virtual void
            fill_context(typename generic_component<FieldType, GenerationStage::constraints>::context_type &context,
                         const StateView &state) = 0;

    protected:
        std::size_t gas = 0;
        std::size_t stack_input = 0;
        std::size_t stack_output = 0;
    };
}    // namespace nil::blueprint::bbf::zkevm_common
