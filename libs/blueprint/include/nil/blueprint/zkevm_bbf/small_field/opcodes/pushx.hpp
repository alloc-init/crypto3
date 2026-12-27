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

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <stdexcept>

#include <nil/blueprint/zkevm_bbf/small_field/opcodes/abstract_opcode.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/rw_256.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename FieldType, GenerationStage stage>
    class zkevm_pushx_bbf : generic_component<FieldType, stage> {
        using typename generic_component<FieldType, stage>::context_type;
        using generic_component<FieldType, stage>::allocate;
        using generic_component<FieldType, stage>::constrain;
        using generic_component<FieldType, stage>::lookup;

    public:
        using typename generic_component<FieldType, stage>::TYPE;

        zkevm_pushx_bbf(context_type &context_object, const opcode_input_type<FieldType, stage> &current_state,
                        std::size_t x) : generic_component<FieldType, stage>(context_object, false) {
            constexpr std::size_t max_code_size = std::numeric_limits<std::uint16_t>::max();
            static_assert(FieldType::modulus > 2 * max_code_size + 33);

            std::array<TYPE, 32> value_bytes {};
            if constexpr (stage == GenerationStage::assignment) {
                zkevm_common::assign_word_bytes(value_bytes, current_state.additional_input());
            }
            zkevm_common::allocate_word_bytes(context_object, value_bytes, 0);
            const auto first_immediate = value_bytes.size() - x;
            for (std::size_t i = 0; i < first_immediate; ++i) {
                constrain(value_bytes[i]);
            }

            if constexpr (stage == GenerationStage::constraints) {
                zkevm_common::constrain_push(context_object, current_state, x);
                constrain(current_state.call_id(1) - current_state.call_id(0));
                constrain(current_state.call_id_next() - current_state.call_id(1));
                constrain(current_state.bytecode_id_next() - current_state.bytecode_id(1));

                lookup(rw_256_table<FieldType, stage>::stack_8_bit_lookup(current_state.call_id(0),
                                                                          current_state.stack_size(0),
                                                                          current_state.rw_counter(0),
                                                                          TYPE(1),    // is_write
                                                                          value_bytes),
                       "zkevm_rw_256");
            }

            if (x == 0) {
                return;
            }

            TYPE code_size, trailing_bytes;
            std::size_t immediate_bytes = 0;
            if constexpr (stage == GenerationStage::assignment) {
                const auto size = current_state.bytecode_size();
                const auto pc = current_state.pc();
                if (size > max_code_size || pc >= size) {
                    throw std::out_of_range("PUSH requires a PC inside a 16-bit bytecode length");
                }
                const auto available = size - pc - 1;
                immediate_bytes = std::min(x, available);
                code_size = size;
                trailing_bytes = available - immediate_bytes;
            }
            allocate(code_size, 32, 0);
            allocate(trailing_bytes, 33, 0);

            TYPE present_count = 0;
            TYPE previous_present;
            for (std::size_t i = first_immediate; i < value_bytes.size(); ++i) {
                const auto row = i / 16;
                const auto offset = i - first_immediate + 1;
                TYPE present;
                if constexpr (stage == GenerationStage::assignment) {
                    present = offset <= immediate_bytes;
                }
                allocate(present, 16 + i % 16, row);
                constrain(present * (present - 1));
                if (i != first_immediate) {
                    constrain(present * (1 - previous_present));
                }
                constrain((1 - present) * value_bytes[i]);
                present_count += present;
                previous_present = present;

                if constexpr (stage == GenerationStage::constraints) {
                    lookup({2 * present, present * (current_state.pc(row) + offset), present * value_bytes[i], TYPE(0),
                            present * current_state.bytecode_id(row)},
                           "zkevm_bytecode");
                }
            }

            // Present bytes form a prefix. Extra code after the immediate is possible only
            // when the prefix fills it. The range checks make the distance an integer identity.
            constrain((1 - previous_present) * trailing_bytes);
            if constexpr (stage == GenerationStage::constraints) {
                const TYPE pc = current_state.pc(0);
                const TYPE bytecode_id = current_state.bytecode_id(0);
                constrain(code_size - pc - 1 - present_count - trailing_bytes);
                lookup({code_size}, "chunk_16_bits/full");
                lookup({pc}, "chunk_16_bits/full");
                lookup({trailing_bytes}, "chunk_16_bits/full");
                lookup({TYPE(1), TYPE(0), code_size, TYPE(0), bytecode_id}, "zkevm_bytecode");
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
}    // namespace nil::blueprint::bbf::zkevm_small_field
