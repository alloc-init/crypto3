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

#include <stdexcept>
#include <nil/blueprint/bbf/generic.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename FieldType, GenerationStage stage>
    class word_size : public generic_component<FieldType, stage> {
        using generic_component<FieldType, stage>::allocate;
        using generic_component<FieldType, stage>::copy_constrain;
        using generic_component<FieldType, stage>::constrain;

    public:
        using typename generic_component<FieldType, stage>::TYPE;
        using typename generic_component<FieldType, stage>::context_type;

    public:
        TYPE size;

        // Computes the number of 32-byte words required to store a given number of bytes.
        word_size(context_type &context_object, TYPE byte_size_input) :
            generic_component<FieldType, stage>(context_object, false) {
            static_assert(FieldType::modulus > (1u << 30));
            using value_type = typename FieldType::value_type;
            TYPE low, high, remainder;
            if constexpr (stage == GenerationStage::assignment) {
                const auto bytes = byte_size_input.to_integral();
                if (bytes >= (1u << 30))
                    throw std::length_error("small-field memory exceeds 30-bit capacity");
                low = bytes & 0xffff;
                high = bytes >> 16;
                remainder = (bytes + 31) % 32;
            }
            // All three scratch cells may be globally U16-checked. Keep the wide
            // quotient as an expression so the 65,536th word can be represented.
            allocate(low, 0, 0);
            allocate(high, 1, 0);
            allocate(remainder, 2, 0);
            constrain(byte_size_input - low - 65536 * high);
            this->lookup(low, "chunk_16_bits/full");
            this->lookup(high, "chunk_16_bits/full");
            this->lookup(4 * high, "chunk_16_bits/full");
            this->lookup(remainder, "chunk_16_bits/full");
            this->lookup(2048 * remainder, "chunk_16_bits/full");
            static const auto inv32 = value_type(32).inversed();
            const TYPE low_words = (low + 31 - remainder) * inv32;
            this->lookup(low_words, "chunk_16_bits/full");
            size = 2048 * high + low_words;
        };
    };
}    // namespace nil::blueprint::bbf::zkevm_small_field
