//---------------------------------------------------------------------------//
// Copyright (c) 2024 Dmitrii Tabalin   <d.tabalin@nil.foundation>
// Copyright (c) 2024 Alexey Yashunsky  <a.yashunsky@nil.foundation>
// Copyright (c) 2024 Elena Tatuzova    <e.tatuzova@nil.foundation>
//
// MIT License
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.
//---------------------------------------------------------------------------//

#pragma once

#include <iostream>
#include <optional>

#include <boost/assert.hpp>
#include <boost/bimap.hpp>

#include <nil/blueprint/zkevm_bbf/types/copy_event.hpp>

#include <nil/blueprint/zkevm_bbf/util.hpp>
#include <nil/blueprint/zkevm_bbf/opcodes/stack_opcode_families.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/abstract_opcode.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/pushx.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/mload.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/mstore.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/mstore8.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/add_sub.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/addmod.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/div_mod.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/exp.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/mulmod.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/bitwise.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/byte.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/cmp.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/calldatasize.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/calldataload.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/callvalue.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/iszero.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/mul.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/not.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/padding.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/jump.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/jumpi.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/dupx.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/sdiv_smod.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/return.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/error_gas.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/identity_precompile.hpp>
// #include <nil/blueprint/zkevm_bbf/small_field/opcodes/err1.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/signextend.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/sload.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/sstore.hpp>
// #include <nil/blueprint/zkevm_bbf/small_field/opcodes/tload.hpp>
// #include <nil/blueprint/zkevm_bbf/small_field/opcodes/tstore.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/shl.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/shr.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/sar.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/clz.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/swapx.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/pop.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/codecopy.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/stop.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/keccak.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/mcopy.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/returndatasize.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/returndatacopy.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/error_returndata.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/call.hpp>
// #include <nil/blueprint/zkevm_bbf/small_field/opcodes/delegatecall.hpp>
// #include <nil/blueprint/zkevm_bbf/small_field/opcodes/staticcall.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/gas.hpp>
// #include <nil/blueprint/zkevm_bbf/small_field/opcodes/revert.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/start_block.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/start_transaction.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/start_call.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/end_call.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/end_transaction.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/end_block.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/codesize.hpp>
// #include <nil/blueprint/zkevm_bbf/small_field/opcodes/extcodesize.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/pc.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/msize.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/logx.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/address.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/block_context.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/block_hash.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/root_sender.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename BlueprintFieldType>
    std::map<zkevm_opcode, std::shared_ptr<opcode_abstract<BlueprintFieldType>>> get_opcode_implementations(
        bool include_exp = true, bool include_keccak = false, bool include_returndata = false,
        bool include_block_context = false, bool prove_storage = false, bool include_root_sender = false,
        std::optional<std::size_t> root_copy_size = std::nullopt, bool prove_rollback = false,
        bool include_receipt_logs = false, bool include_block_hash = false, bool include_static_call = false,
        bool include_memory_copy = false, zkevm_opcode direct_opcode = zkevm_opcode::STATICCALL,
        bool prove_memory_oog = false) {
        std::map<zkevm_opcode, std::shared_ptr<opcode_abstract<BlueprintFieldType>>> opcodes;
#include <nil/blueprint/zkevm_bbf/opcodes/common_registry.inc>

        if (include_root_sender) {
            opcodes[zkevm_opcode::ORIGIN] = std::make_shared<zkevm_root_sender_operation<BlueprintFieldType>>();
            opcodes[zkevm_opcode::CALLER] = std::make_shared<zkevm_root_sender_operation<BlueprintFieldType>>();
        }
        if (include_block_hash)
            opcodes[zkevm_opcode::BLOCKHASH] = std::make_shared<zkevm_block_hash_operation<BlueprintFieldType>>();
        if (include_block_context) {
            opcodes[zkevm_opcode::NUMBER] =
                std::make_shared<zkevm_block_context_operation<BlueprintFieldType, zkevm_opcode::NUMBER>>();
            opcodes[zkevm_opcode::TIMESTAMP] =
                std::make_shared<zkevm_block_context_operation<BlueprintFieldType, zkevm_opcode::TIMESTAMP>>();
        }

        if (include_exp) {
            opcodes[zkevm_opcode::EXP] = std::make_shared<zkevm_exp_operation<BlueprintFieldType>>();
            opcodes[zkevm_opcode::error_exp] =
                std::make_shared<zkevm_exp_operation<BlueprintFieldType, true>>(prove_rollback);
        }
        opcodes[zkevm_opcode::SLT] = std::make_shared<zkevm_cmp_operation<BlueprintFieldType>>(cmp_type::C_SLT);
        opcodes[zkevm_opcode::SGT] = std::make_shared<zkevm_cmp_operation<BlueprintFieldType>>(cmp_type::C_SGT);
        opcodes[zkevm_opcode::EQ] = std::make_shared<zkevm_cmp_operation<BlueprintFieldType>>(cmp_type::C_EQ);
        opcodes[zkevm_opcode::CLZ] = std::make_shared<zkevm_clz_operation<BlueprintFieldType>>();
        if (include_keccak) {
            opcodes[zkevm_opcode::KECCAK256] = std::make_shared<zkevm_keccak_operation<BlueprintFieldType>>();
        }

        opcodes[zkevm_opcode::SLOAD] = std::make_shared<zkevm_sload_operation<BlueprintFieldType>>(prove_storage);
        opcodes[zkevm_opcode::SSTORE] =
            std::make_shared<zkevm_sstore_operation<BlueprintFieldType>>(prove_storage, prove_rollback);
        if (prove_rollback) {
            opcodes[zkevm_opcode::error_sstore] = std::make_shared<zkevm_error_sstore_operation<BlueprintFieldType>>();
        }

        if (root_copy_size) {
            opcodes[zkevm_opcode::CALLDATACOPY] =
                std::make_shared<zkevm_codecopy_operation<BlueprintFieldType, false, copy_operand_type::calldata>>(
                    *root_copy_size);
        }

        opcodes[zkevm_opcode::error_calldatacopy] =
            std::make_shared<zkevm_codecopy_operation<BlueprintFieldType, true, copy_operand_type::calldata>>(
                0, prove_rollback);
        opcodes[zkevm_opcode::error_codecopy] =
            std::make_shared<zkevm_codecopy_operation<BlueprintFieldType, true>>(0, prove_rollback);

        if (prove_memory_oog) {
            opcodes[zkevm_opcode::MLOAD] = std::make_shared<zkevm_mload_operation<BlueprintFieldType>>(true);
            opcodes[zkevm_opcode::error_mload] =
                std::make_shared<zkevm_fixed_memory_fault_operation<BlueprintFieldType, zkevm_opcode::error_mload>>(
                    0, prove_rollback);
            opcodes[zkevm_opcode::MSTORE] = std::make_shared<zkevm_mstore_operation<BlueprintFieldType>>(true);
            opcodes[zkevm_opcode::error_mstore] =
                std::make_shared<zkevm_fixed_memory_fault_operation<BlueprintFieldType, zkevm_opcode::error_mstore>>(
                    0, prove_rollback);
            opcodes[zkevm_opcode::MSTORE8] = std::make_shared<zkevm_mstore8_operation<BlueprintFieldType>>(true);
            opcodes[zkevm_opcode::error_mstore8] =
                std::make_shared<zkevm_fixed_memory_fault_operation<BlueprintFieldType, zkevm_opcode::error_mstore8>>(
                    0, prove_rollback);
        }
        if (include_memory_copy) {
            opcodes[zkevm_opcode::MCOPY] = std::make_shared<zkevm_mcopy_operation<BlueprintFieldType>>();
            opcodes[zkevm_opcode::error_mcopy] =
                std::make_shared<zkevm_error_mcopy_operation<BlueprintFieldType>>(prove_rollback);
        }
        if (include_returndata) {
            opcodes[zkevm_opcode::RETURNDATASIZE] =
                std::make_shared<zkevm_returndatasize_operation<BlueprintFieldType>>();
            opcodes[zkevm_opcode::RETURNDATACOPY] =
                std::make_shared<zkevm_returndatacopy_operation<BlueprintFieldType>>();
            opcodes[zkevm_opcode::error_returndata] =
                std::make_shared<zkevm_error_returndata_operation<BlueprintFieldType>>();
        }
        if (include_static_call && direct_opcode == zkevm_opcode::CALL)
            opcodes[zkevm_opcode::CALL] = std::make_shared<zkevm_call_operation<BlueprintFieldType, false, true>>();
        else
            opcodes[zkevm_opcode::CALL] = std::make_shared<zkevm_call_operation<BlueprintFieldType>>();
        if (include_static_call)
            opcodes[zkevm_opcode::STATICCALL] = std::make_shared<zkevm_call_operation<BlueprintFieldType, true>>();
        opcodes[zkevm_opcode::CODESIZE] = std::make_shared<zkevm_codesize_operation<BlueprintFieldType>>();

        if (include_receipt_logs) {
            zkevm_common::register_log_family<zkevm_log_operation<BlueprintFieldType>>(opcodes);
        }

        opcodes[zkevm_opcode::REVERT] = std::make_shared<zkevm_return_operation<BlueprintFieldType, true>>();
        opcodes[zkevm_opcode::identity_precompile] =
            std::make_shared<zkevm_identity_precompile_operation<BlueprintFieldType>>();
        opcodes[zkevm_opcode::error_stack] =
            std::make_shared<zkevm_error_stack_operation<BlueprintFieldType>>(prove_rollback);
        opcodes[zkevm_opcode::INVALID] = std::make_shared<zkevm_invalid_operation<BlueprintFieldType>>(prove_rollback);

        opcodes[zkevm_opcode::error_gas] =
            std::make_shared<zkevm_error_gas_operation<BlueprintFieldType>>(prove_rollback);
        if (include_static_call)
            opcodes[zkevm_opcode::end_call] = std::make_shared<zkevm_end_call_operation<BlueprintFieldType, true>>();
        else
            opcodes[zkevm_opcode::end_call] = std::make_shared<zkevm_end_call_operation<BlueprintFieldType>>();
        return opcodes;
    }
}    // namespace nil::blueprint::bbf::zkevm_small_field
