#pragma once

#include <algorithm>
#include <cstddef>
#include <vector>

namespace nil::blueprint::bbf::zkevm_small_field::detail {
    template<typename Chunk>
    Chunk byte_limb(const std::vector<Chunk> &bytes, std::size_t i) {
        return bytes[2 * i] + 256 * bytes[2 * i + 1];
    }

    // Both operands are little-endian arrays of bytes. Return the two convolution coefficients
    // belonging to a 16-bit limb, before propagating their carry to the next limb.
    template<typename Chunk>
    Chunk byte_product_limb(const std::vector<Chunk> &lhs, const std::vector<Chunk> &rhs, std::size_t limb) {
        auto coefficient = [&](std::size_t byte) {
            Chunk sum = 0;
            const std::size_t begin = byte + 1 > rhs.size() ? byte + 1 - rhs.size() : 0;
            const std::size_t end = std::min(byte + 1, lhs.size());
            for (std::size_t i = begin; i < end; ++i) {
                sum += lhs[i] * rhs[byte - i];
            }
            return sum;
        };
        return coefficient(2 * limb) + 256 * coefficient(2 * limb + 1);
    }
}    // namespace nil::blueprint::bbf::zkevm_small_field::detail
