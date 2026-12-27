#pragma once

#include <cstddef>
#include <nil/blueprint/zkevm_bbf/types/opcode_enum.hpp>

namespace nil::blueprint::bbf {
    enum class evm_execution_protocol { nil_evmpp, ethereum_paris };

    inline bool execution_opcode_available(evm_execution_protocol rules, std::size_t opcode) {
        // Neither Paris nor the pinned Nil Cancun jump table includes CLZ.
        if (opcode == 0x1e)
            return false;
        if (rules == evm_execution_protocol::nil_evmpp)
            return true;
        // BLOBHASH/BLOBBASEFEE, TLOAD/TSTORE/MCOPY and PUSH0 are later forks.
        return opcode != 0x49 && opcode != 0x4a && (opcode < 0x5c || opcode > 0x5f);
    }

    inline bool supported_static_child_opcode(std::size_t op) {
        if (op <= 0x1e || (op >= 0x34 && op <= 0x39) || (op >= 0x50 && op <= 0x53) || (op >= 0x56 && op <= 0x5b) ||
            (op >= 0x5e && op <= 0x9f))
            return true;
        return op == 0x20 || op == 0x3d || op == 0x3e || op == 0xf3 || op == 0xfd ||
               op == opcode_to_number(zkevm_opcode::start_call) || op == opcode_to_number(zkevm_opcode::end_call) ||
               op == opcode_to_number(zkevm_opcode::identity_precompile);
    }
    inline bool static_instruction_writes_stack(zkevm_opcode op) {
        switch (op) {
            case zkevm_opcode::MLOAD:
            case zkevm_opcode::CALLDATASIZE:
            case zkevm_opcode::CALLVALUE:
            case zkevm_opcode::RETURNDATASIZE:
            case zkevm_opcode::PC:
            case zkevm_opcode::MSIZE:
            case zkevm_opcode::GAS:
            case zkevm_opcode::KECCAK256:
            case zkevm_opcode::CODESIZE:
                return true;
            default:
                return false;
        }
    }

}    // namespace nil::blueprint::bbf
