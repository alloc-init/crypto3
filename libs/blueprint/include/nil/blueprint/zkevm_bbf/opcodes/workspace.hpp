#pragma once

#include <cstddef>

// The first u16_columns columns of each opcode workspace have a global U16
// lookup. Shared gadgets use this same layout when selecting local range checks.
namespace nil::blueprint::bbf::zkevm_big_field {
    struct opcode_workspace {
        static constexpr std::size_t columns = 48;
        static constexpr std::size_t u16_columns = 32;
    };
}    // namespace nil::blueprint::bbf::zkevm_big_field

namespace nil::blueprint::bbf::zkevm_small_field {
    struct opcode_workspace {
        static constexpr std::size_t columns = 64;
        static constexpr std::size_t u16_columns = 16;
    };
}    // namespace nil::blueprint::bbf::zkevm_small_field
