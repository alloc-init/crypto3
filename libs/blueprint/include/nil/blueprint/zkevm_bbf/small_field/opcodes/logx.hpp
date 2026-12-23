#pragma once

#include <nil/blueprint/zkevm_bbf/small_field/opcodes/memory_slice_layout.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    // Each counted write has an unconditional forward lookup at a distinct execution RW ID.
    // MSTORE/MSTORE8 additionally require the non-overflow transition in the receipt profile.
    inline std::size_t receipt_frame_write_count(zkevm_opcode opcode) {
        const auto byte = opcode_to_number(opcode);
        if ((byte >= 0x01 && byte <= 0x0b) || (byte >= 0x10 && byte <= 0x1d) || (byte >= 0x5f && byte <= 0x8f))
            return 1;    // arithmetic, PUSH, DUP
        if (byte >= 0x90 && byte <= 0x9f)
            return 2;    // SWAP
        switch (opcode) {
            case zkevm_opcode::MSTORE:
                return 32;
            case zkevm_opcode::MSTORE8:
            case zkevm_opcode::CALLDATALOAD:
            case zkevm_opcode::SLOAD:
            case zkevm_opcode::ORIGIN:
            case zkevm_opcode::CALLER:
            case zkevm_opcode::BLOCKHASH:
            case zkevm_opcode::NUMBER:
            case zkevm_opcode::TIMESTAMP:
                return 1;
            default:
                return 0;
        }
    }

    template<typename Field, GenerationStage Stage>
    using zkevm_log_bbf = zkevm_common::memory_slice_opcode<Field, Stage, memory_slice_layout<Field, Stage>, false>;

    template<typename Field>
    using zkevm_log_operation =
        zkevm_common::mode_component_opcode<opcode_abstract<Field>, zkevm_log_bbf, 2, std::size_t>;
}    // namespace nil::blueprint::bbf::zkevm_small_field
