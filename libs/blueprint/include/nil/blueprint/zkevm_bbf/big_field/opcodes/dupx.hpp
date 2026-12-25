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

#include <nil/blueprint/zkevm_bbf/big_field/opcodes/abstract_opcode.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/stack_word_lookup.hpp>
#include <nil/blueprint/zkevm_bbf/opcodes/stack_operations.hpp>

namespace nil {
    namespace blueprint {
        namespace bbf {
            namespace zkevm_big_field {
                template<typename Field, GenerationStage Stage>
                class zkevm_dupx_bbf : public zkevm_common::duplicate_stack_word<Field, Stage, opcode_input_type<Field,
                                Stage>,
                            stack_word_lookup<Field, Stage>> {
                    using base = zkevm_common::duplicate_stack_word<Field, Stage, opcode_input_type<Field, Stage>,
                        stack_word_lookup<Field, Stage>>;

                public:
                    using base::base;
                };

                template<typename Field>
                class zkevm_dupx_operation : public zkevm_common::indexed_stack_operation<opcode_abstract<Field>,
                            zkevm_dupx_bbf> {
                    using base = zkevm_common::indexed_stack_operation<opcode_abstract<Field>, zkevm_dupx_bbf>;

                public:
                    using base::base;
                };
            }
        }
    }
} // namespace nil::blueprint::bbf::zkevm_big_field
