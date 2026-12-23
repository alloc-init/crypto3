#pragma once

#include <stdexcept>
#include <vector>
#include <nil/blueprint/zkevm_bbf/input_generators/opcode_tester.hpp>

namespace opcode_fixtures {
    inline nil::blueprint::bbf::zkevm_opcode_tester program(const std::vector<std::uint8_t> &wire) {
        using namespace nil::blueprint::bbf;
        zkevm_opcode_tester result;
        for (std::size_t pc = 0; pc < wire.size();) {
            const auto op = wire[pc++];
            const std::size_t size = op >= 0x60 && op <= 0x7f ? op - 0x5f : 0;
            if (size > wire.size() - pc)
                throw std::invalid_argument("Truncated fixture instruction");
            result.push_opcode(opcode_from_number(op),
                               std::vector<std::uint8_t>(wire.begin() + pc, wire.begin() + pc + size));
            pc += size;
        }
        return result;
    }
}    // namespace opcode_fixtures
