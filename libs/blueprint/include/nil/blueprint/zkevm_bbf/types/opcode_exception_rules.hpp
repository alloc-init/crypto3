#pragma once

#include <cstddef>

namespace nil::blueprint::bbf {
    struct opcode_exception_rule {
        std::size_t stack_items = 0;
        // A zero cost limits the preflight to stack checks for dynamically priced opcodes.
        std::size_t static_gas = 0;
        bool grows_stack = false;
    };

    constexpr opcode_exception_rule get_opcode_exception_rule(std::size_t opcode) {
        if (opcode >= 0x60 && opcode <= 0x7f) {    // PUSH1–PUSH32
            return {0, 3, true};
        }
        if (opcode >= 0x80 && opcode <= 0x8f) {    // DUP1–DUP16
            return {opcode - 0x80 + 1, 3, true};
        }
        if (opcode >= 0x90 && opcode <= 0x9f) {    // SWAP1–SWAP16
            return {opcode - 0x90 + 2, 3};
        }
        if (opcode >= 0xa0 && opcode <= 0xa4) {    // LOG0–LOG4
            return {opcode - 0xa0 + 2};
        }

        switch (opcode) {
            // ADD, SUB, comparisons, binary bitwise operations, BYTE, and shifts.
            case 0x01:
            case 0x03:
            case 0x10:
            case 0x11:
            case 0x12:
            case 0x13:
            case 0x14:
            case 0x16:
            case 0x17:
            case 0x18:
            case 0x1a:
            case 0x1b:
            case 0x1c:
            case 0x1d:
                return {2, 3};
            // MUL, DIV, SDIV, MOD, SMOD, SIGNEXTEND.
            case 0x02:
            case 0x04:
            case 0x05:
            case 0x06:
            case 0x07:
            case 0x0b:
                return {2, 5};
            case 0x08:
            case 0x09:    // ADDMOD, MULMOD
                return {3, 8};
            case 0x15:
            case 0x19:
            case 0x35:
            case 0x49:    // ISZERO, NOT, CALLDATALOAD, BLOBHASH
                return {1, 3};
            case 0x1e:    // CLZ
                return {1, 5};
            // Fixed-price instructions that push one item without consuming any.
            case 0x30:
            case 0x32:
            case 0x33:
            case 0x34:
            case 0x36:
            case 0x38:
            case 0x3a:
            case 0x3d:
            case 0x41:
            case 0x42:
            case 0x43:
            case 0x44:
            case 0x45:
            case 0x46:
            case 0x48:
            case 0x4a:
            case 0x58:
            case 0x59:
            case 0x5a:
            case 0x5f:
                return {0, 2, true};
            case 0x47:    // SELFBALANCE
                return {0, 5, true};
            case 0x40:    // BLOCKHASH
                return {1, 20};
            case 0x50:    // POP
                return {1, 2};
            case 0x56:    // JUMP
                return {1, 8};
            case 0x57:    // JUMPI
                return {2, 10};
            case 0x5b:    // JUMPDEST
                return {0, 1};
            case 0x5c:    // TLOAD
                return {1, 100};
            case 0x5d:    // TSTORE
                return {2, 100};

            // Instructions with dynamic cost or other execution checks.
            case 0x31:
            case 0x3b:
            case 0x3f:
            case 0x51:
            case 0x54:
            case 0xff:
                return {1};
            case 0x0a:
            case 0x20:
            case 0x52:
            case 0x53:
            case 0x55:
            case 0xf3:
            case 0xfd:
                return {2};
            case 0x37:
            case 0x39:
            case 0x3e:
            case 0x5e:
            case 0xf0:
                return {3};
            case 0x3c:
            case 0xf5:
                return {4};
            case 0xf4:
            case 0xfa:
                return {6};
            case 0xf1:
            case 0xf2:
                return {7};
            default:
                return {};
        }
    }
}    // namespace nil::blueprint::bbf
