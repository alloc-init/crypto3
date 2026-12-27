#pragma once

#include <cstddef>
#include <cstdint>

namespace nil::blueprint::bbf {
    constexpr std::size_t legacy_push_data_size(std::uint8_t opcode) {
        return opcode >= 0x60 && opcode <= 0x7f ? opcode - 0x5f : 0;
    }
}    // namespace nil::blueprint::bbf
