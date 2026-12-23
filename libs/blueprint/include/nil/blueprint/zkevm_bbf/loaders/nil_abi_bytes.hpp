#pragma once

#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>

namespace nil::blueprint::bbf::nil_abi_detail {
    // Decode the dynamic bytes argument whose offset word starts at head_byte.
    // The pinned Go decoder permits unaligned or overlapping data and ignores padding.
    inline std::optional<std::span<const std::uint8_t>> dynamic_bytes(std::span<const std::uint8_t> args,
                                                                      std::size_t head_byte) {
        const auto read_size = [&](std::size_t pos) -> std::optional<std::size_t> {
            if (pos > args.size() || args.size() - pos < 32)
                return std::nullopt;
            std::size_t value = 0;
            for (const auto byte : args.subspan(pos, 32)) {
                if (value > (std::numeric_limits<std::size_t>::max() - byte) / 256)
                    return std::nullopt;
                value = value * 256 + byte;
            }
            return value;
        };
        const auto offset = read_size(head_byte);
        if (!offset)
            return std::nullopt;
        const auto size = read_size(*offset);
        if (!size)
            return std::nullopt;
        const auto data = args.subspan(*offset + 32);
        if (*size > data.size())
            return std::nullopt;
        return data.first(*size);
    }
}    // namespace nil::blueprint::bbf::nil_abi_detail
