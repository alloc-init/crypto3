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

#include <algorithm>
#include <array>
#include <vector>
#include <nil/blueprint/zkevm_bbf/opcodes/arithmetic_transition.hpp>

namespace nil::blueprint::bbf::zkevm_common {
    enum bitwise_type { B_AND, B_OR, B_XOR };
    constexpr zkevm_opcode bitwise_opcode(bitwise_type op) {
        constexpr std::array opcodes {zkevm_opcode::AND, zkevm_opcode::OR, zkevm_opcode::XOR};
        return opcodes.at(static_cast<std::size_t>(op));
    }

    // Four rows each hold eight corresponding bytes of both operands and both table outputs.
    template<typename Field, GenerationStage Stage>
    class bitwise_bytes : generic_component<Field, Stage> {
        using base = generic_component<Field, Stage>;

    public:
        using typename base::TYPE;
        std::vector<TYPE> lhs, rhs, and_result, xor_result;
        template<class State>
        bitwise_bytes(typename base::context_type &ctx, const State &state) :
            base(ctx, false), lhs(32), rhs(32), and_result(32), xor_result(32) {
            if constexpr (Stage == GenerationStage::assignment) {
                const auto a = state.stack_top(), b = state.stack_top(1);
                const auto copy_bytes = [](auto &dest, const zkevm_word_type &word) {
                    const auto bytes = w_to_8(word);
                    std::copy(bytes.begin(), bytes.end(), dest.begin());
                };
                copy_bytes(lhs, a);
                copy_bytes(rhs, b);
                copy_bytes(and_result, a & b);
                copy_bytes(xor_result, a ^ b);
            }
            for (std::size_t i = 0; i < lhs.size(); ++i) {
                this->allocate(lhs[i], i % 8, i / 8);
                this->allocate(rhs[i], i % 8 + 8, i / 8);
                this->allocate(and_result[i], i % 8 + 16, i / 8);
                this->allocate(xor_result[i], i % 8 + 24, i / 8);
            }
            for (std::size_t i = 0; i < lhs.size(); ++i) {
                this->lookup({lhs[i], rhs[i], and_result[i], xor_result[i]}, "byte_and_xor_table/full");
            }
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_common
