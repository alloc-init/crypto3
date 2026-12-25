#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace nil::crypto3::containers::mpt {
    using bytes = std::vector<std::uint8_t>;
    using view = std::span<const std::uint8_t>;
    using digest = std::array<std::uint8_t, 32>;
    inline constexpr std::size_t inline_limit = digest {}.size();

    enum class node_kind : std::uint8_t { leaf, extension, branch };

    // Codecs expose paths as nibbles. A child is absent, an embedded node or a raw digest.
    struct node {
        node_kind type {};
        bytes path, payload;
        std::array<bytes, 16> children {};
    };

    inline bytes nibbles(view key) {
        bytes path;
        path.reserve(2 * key.size());
        for (auto byte : key) {
            path.push_back(byte >> 4);
            path.push_back(byte & 15);
        }
        return path;
    }

    inline std::size_t common_prefix(view a, view b) {
        return std::mismatch(a.begin(), a.end(), b.begin(), b.end()).first - a.begin();
    }
}    // namespace nil::crypto3::containers::mpt
