//---------------------------------------------------------------------------//
// Copyright (c) 2026 Alloc Init Labs Inc.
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

#ifndef CRYPTO3_HASH_DETAIL_SHAKE_PADDING_HPP
#define CRYPTO3_HASH_DETAIL_SHAKE_PADDING_HPP

#include <algorithm>
#include <cstddef>
#include <stdexcept>
#include <vector>

namespace nil {
    namespace crypto3 {
        namespace hashes {
            namespace detail {
                template<typename PolicyType>
                class shake_padder {
                    using word_type = typename PolicyType::word_type;
                    using block_type = typename PolicyType::block_type;
                    static constexpr std::size_t word_bits = PolicyType::word_bits;
                    static constexpr std::size_t block_bits = PolicyType::block_bits;

                public:
                    static std::vector<block_type> get_padded_blocks(const block_type &block, std::size_t bits) {
                        if (bits > block_bits) {
                            throw std::invalid_argument("SHAKE input exceeds the rate block");
                        }

                        // FIPS 202 appends 1111 and pad10*1. The five initial ones and the final
                        // one must fit, even for a bit string that ends partway through a byte.
                        constexpr std::size_t suffix_bits = 5;
                        std::vector<block_type> blocks(bits + suffix_bits + 1 > block_bits ? 2 : 1);

                        // A partially filled cache can retain data from a previous block.
                        const std::size_t words = bits / word_bits;
                        std::copy_n(block.begin(), words, blocks.front().begin());
                        if (bits % word_bits != 0) {
                            blocks.front()[words] = block[words] & ((word_type {1} << (bits % word_bits)) - 1);
                        }

                        for (std::size_t bit = bits; bit < bits + suffix_bits; ++bit) {
                            auto &lane = blocks[bit / block_bits][(bit % block_bits) / word_bits];
                            lane |= word_type {1} << (bit % word_bits);
                        }
                        blocks.back().back() |= word_type {1} << (word_bits - 1);
                        return blocks;
                    }
                };
            }    // namespace detail
        }    // namespace hashes
    }    // namespace crypto3
}    // namespace nil

#endif    // CRYPTO3_HASH_DETAIL_SHAKE_PADDING_HPP
