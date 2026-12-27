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

#include <nil/blueprint/zkevm_bbf/opcodes/memory_access.hpp>

#include <nil/blueprint/zkevm_bbf/opcodes/data_context.hpp>

#include <algorithm>
#include <numeric>

#include <nil/blueprint/zkevm_bbf/types/zkevm_word.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/memory_range.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/memory_cost.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/max_30.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/word_size.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/abstract_opcode.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename FieldType, GenerationStage stage>
    class zkevm_mstore8_bbf : generic_component<FieldType, stage> {
        using typename generic_component<FieldType, stage>::context_type;
        using generic_component<FieldType, stage>::allocate;
        using generic_component<FieldType, stage>::copy_constrain;
        using generic_component<FieldType, stage>::constrain;
        using generic_component<FieldType, stage>::lookup;
        using generic_component<FieldType, stage>::lookup_table;

    public:
        using typename generic_component<FieldType, stage>::TYPE;

        zkevm_mstore8_bbf(context_type &context_object, const opcode_input_type<FieldType, stage> &current_state,
                          bool prove_memory_oog = false) : generic_component<FieldType, stage>(context_object, false) {
            zkevm_common::bounded_memory_access<FieldType, stage, 1, memory_range<FieldType, stage>,
                                                word_size<FieldType, stage>, max_30<FieldType, stage>,
                                                memory_cost<FieldType, stage>>
                access(context_object, current_state);

            // Allocate the value to write.
            std::array<TYPE, 32> bytes;
            if constexpr (stage == GenerationStage::assignment) {
                zkevm_common::assign_word_bytes(bytes, current_state.stack_top(1));
            }
            zkevm_common::allocate_word_bytes<true>(context_object, bytes, 22);

            TYPE need_lookup = 1 - access.overflow;
            if constexpr (stage == GenerationStage::constraints) {
                if (prove_memory_oog)
                    constrain(access.overflow);
                constrain(current_state.pc_next() - current_state.pc(1) - 1);    // PC transition
                constrain(access.overflow *
                          (current_state.gas_next() + 1));    // GAS transition in the case of overflow
                constrain((1 - access.overflow) * (current_state.gas(1) - current_state.gas_next() - access.gas));
                // GAS transition without overflow
                constrain(current_state.stack_size(1) - current_state.stack_size_next() -
                          2);    // stack_size transition
                constrain(current_state.memory_size(0) -
                          access.previous_words);    // access.previous_words variable correctness
                constrain(access.overflow * (current_state.memory_size_next() - current_state.memory_size(1)));
                // memory_size transition in the case of overflow
                constrain((1 - access.overflow) * (current_state.memory_size_next() - access.next_words));
                // memory_size transition without overflow
                constrain(current_state.rw_counter_next() - current_state.rw_counter(1) - 2 - need_lookup);
                // rw_counter transition

                lookup(rw_256_table<FieldType, stage>::stack_16_bit_lookup(current_state.call_id(1),
                                                                           current_state.stack_size(1) - 1,
                                                                           current_state.rw_counter(1),
                                                                           TYPE(0),    // is_write
                                                                           access.address_limbs),
                       "zkevm_rw_256");
                lookup(rw_256_table<FieldType, stage>::stack_8_bit_lookup(current_state.call_id(1),
                                                                          current_state.stack_size(1) - 2,
                                                                          current_state.rw_counter(1) + 1,
                                                                          TYPE(0),    // is_write
                                                                          bytes),
                       "zkevm_rw_256");
                std::vector<TYPE> tmp = rw_8_table<FieldType, stage>::memory_lookup(current_state.call_id(0),
                                                                                    access.address,
                                                                                    current_state.rw_counter(0) + 2,
                                                                                    TYPE(1),    // is_write
                                                                                    bytes[31]);
                for (std::size_t j = 0; j < tmp.size(); j++)
                    tmp[j] = tmp[j] * need_lookup;
                lookup(tmp, "zkevm_rw_8");
            }
        }
    };

    template<typename FieldType>
    class zkevm_mstore8_operation
        : public zkevm_common::mode_component_opcode<opcode_abstract<FieldType>, zkevm_mstore8_bbf, 2, bool> {
        using base = zkevm_common::mode_component_opcode<opcode_abstract<FieldType>, zkevm_mstore8_bbf, 2, bool>;

    public:
        explicit zkevm_mstore8_operation(bool prove_memory_oog = false) : base(prove_memory_oog) {
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_small_field
