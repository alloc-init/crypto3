#pragma once

#include <cstddef>
#include <memory>
#include <nil/blueprint/zkevm_bbf/types/opcode_enum.hpp>

namespace nil::blueprint::bbf::zkevm_common {
    // Each factory supplies its own components. The immediate widths and stack
    // depths come from the EVM byte encoding, independently of the field layout.
    template<class Push, class Dup, class Swap, class Registry>
    void register_stack_opcode_families(Registry &opcodes) {
        for (std::size_t width = 0; width <= 32; ++width)
            opcodes.emplace(opcode_from_number(0x5f + width), std::make_shared<Push>(width));
        for (std::size_t depth = 1; depth <= 16; ++depth) {
            opcodes.emplace(opcode_from_number(0x7f + depth), std::make_shared<Dup>(depth));
            opcodes.emplace(opcode_from_number(0x8f + depth), std::make_shared<Swap>(depth));
        }
    }

    template<class Log, class Registry>
    void register_log_family(Registry &opcodes) {
        for (std::size_t topics = 0; topics <= 4; ++topics)
            opcodes.emplace(opcode_from_number(0xa0 + topics), std::make_shared<Log>(topics));
    }

}    // namespace nil::blueprint::bbf::zkevm_common
