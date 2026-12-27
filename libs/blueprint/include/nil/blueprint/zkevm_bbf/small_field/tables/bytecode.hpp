//---------------------------------------------------------------------------//
// Copyright (c) 2025 Elena Tatuzova <e.tatuzova@nil.foundation>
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

#include <stdexcept>
#include <utility>

#include <nil/blueprint/zkevm_bbf/types/bytecode.hpp>
#include <nil/blueprint/zkevm_bbf/types/hashed_buffers.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    // Component for bytecode table

    template<typename FieldType, GenerationStage stage>
    class bytecode_table : public generic_component<FieldType, stage> {
        using typename generic_component<FieldType, stage>::context_type;
        using generic_component<FieldType, stage>::allocate;
        using generic_component<FieldType, stage>::copy_constrain;
        using generic_component<FieldType, stage>::constrain;
        using generic_component<FieldType, stage>::lookup;
        using generic_component<FieldType, stage>::lookup_table;

    public:
        using typename generic_component<FieldType, stage>::TYPE;
        using input_type =
            std::conditional_t<stage == GenerationStage::assignment, zkevm_keccak_buffers, std::monostate>;

        std::size_t max_bytecode_size;    // Maximum possible  bytecodes sum length

        // interfaces for interaction with other components:
        std::vector<TYPE> tag;            // Row type: 0 (padding), 1 (header), 2 (byte)
        std::vector<TYPE> index;          // Position of the byte within the bytecode
        std::vector<TYPE> value;          // Byte value (for bytes) or total length (for header)
        std::vector<TYPE> is_opcode;      // Flags whether the byte is an opcode (1) or not (0)
        std::vector<TYPE> bytecode_id;    // Bytecode's unique identifier used by zkevm circuit
        // We use it to prevent 16-column bytecode hash repeitition

        static std::size_t get_witness_amount() {
            return 5;
        }

        bytecode_table(context_type &context_object,
                       const input_type &input,
                       std::size_t max_bytecode_size_,
                       bool reserve_padding = false) :
            max_bytecode_size(max_bytecode_size_), tag(max_bytecode_size_), index(max_bytecode_size_),
            value(max_bytecode_size_), is_opcode(max_bytecode_size_), bytecode_id(max_bytecode_size_),
            generic_component<FieldType, stage>(context_object) {
            BOOST_LOG_TRIVIAL(trace) << "Small field bytecode table assignment";

            // If we're in assignment stage, prepare all the values
            if constexpr (stage == GenerationStage::assignment) {
                const auto &bytecodes = input.get_data();
                std::size_t cur = 0;
                const std::size_t capacity = max_bytecode_size - (reserve_padding && max_bytecode_size != 0);

                for (std::size_t i = 0; i < bytecodes.size(); i++) {
                    const auto &buffer = bytecodes[i].first;
                    BOOST_LOG_TRIVIAL(trace) << "Bytecode " << i << " size = " << buffer.size();

                    // Header
                    if (buffer.size() >= capacity - cur) {
                        throw std::invalid_argument("Bytecodes exceed the bytecode row capacity");
                    }
                    tag[cur] = 1;
                    index[cur] = 0;
                    value[cur] = buffer.size();
                    is_opcode[cur] = 0;
                    bytecode_id[cur] = i + 1;
                    cur++;

                    std::size_t push_size = 0;
                    for (std::size_t j = 0; j < buffer.size(); j++, cur++) {
                        auto byte = buffer[j];
                        tag[cur] = 2;
                        value[cur] = byte;
                        index[cur] = j;
                        bytecode_id[cur] = i + 1;
                        is_opcode[cur] = push_size == 0;
                        if (push_size == 0) {
                            push_size = legacy_push_data_size(byte);
                        } else {
                            --push_size;
                        }
                    }
                }
            }
            // allocate everything. NB: this replaces the map from the original component
            for (std::size_t i = 0; i < max_bytecode_size; i++) {
                allocate(tag[i], 0, i);
                allocate(index[i], 1, i);
                allocate(value[i], 2, i);
                allocate(is_opcode[i], 3, i);
                allocate(bytecode_id[i], 4, i);
            }
            // declare dynamic lookup table
            lookup_table("zkevm_bytecode", std::vector<std::size_t>({0, 1, 2, 3, 4}), 0, max_bytecode_size);
            // Raw byte consumers check the row tag but accept both instructions and PUSH data.
            lookup_table("zkevm_bytecode_raw", {0, 1, 2, 4}, 0, max_bytecode_size);
        };
    };
}    // namespace nil::blueprint::bbf::zkevm_small_field
