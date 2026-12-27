//---------------------------------------------------------------------------//
// Copyright (c) 2025 Antoine Cyr <antoinecyr@nil.foundation>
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

#include <cstdint>
#include <stdexcept>
#include <nil/blueprint/bbf/generic.hpp>

namespace nil::blueprint::bbf::zkevm_big_field {
    template<typename FieldType, GenerationStage stage>
    class word_size : public generic_component<FieldType, stage> {
        using generic_component<FieldType, stage>::allocate;
        using generic_component<FieldType, stage>::copy_constrain;
        using generic_component<FieldType, stage>::constrain;

    public:
        using typename generic_component<FieldType, stage>::TYPE;
        using typename generic_component<FieldType, stage>::context_type;

    public:
        TYPE size, low_words;

        // Computes the number of 32-byte words required to store a given number of bytes.
        word_size(context_type &context_object, TYPE byte_size_input) :
            generic_component<FieldType, stage>(context_object, false) {
            static_assert(FieldType::modulus_bits > 33);
            using value_type = typename FieldType::value_type;
            TYPE low_bytes, words, remainder;
            if constexpr (stage == GenerationStage::assignment) {
                const auto bytes = byte_size_input.to_integral();
                if (bytes > UINT32_MAX)
                    throw std::length_error("packed memory exceeds uint32 capacity");
                low_bytes = bytes & 0xffff;
                words = (bytes + 31) / 32;
                remainder = (bytes + 31) % 32;
            }
            allocate(low_bytes, 0, 0);
            allocate(words, 1, 0);
            allocate(remainder, 2, 0);
            static const auto inv65536 = value_type(65536).inversed();
            const TYPE high_bytes = (byte_size_input - low_bytes) * inv65536;
            low_words = words - 2048 * high_bytes;
            this->lookup(low_bytes, "chunk_16_bits/full");
            this->lookup(high_bytes, "chunk_16_bits/full");
            this->lookup(low_words, "chunk_16_bits/full");
            this->lookup(remainder, "chunk_16_bits/full");
            this->lookup(2048 * remainder, "chunk_16_bits/full");
            // low_words is the rounded quotient of the low 16 input bits, in [0,2048].
            constrain(words * 32 - byte_size_input - 31 + remainder);
            size = words;
        };
    };
}    // namespace nil::blueprint::bbf::zkevm_big_field
