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
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

#include <boost/assert.hpp>
#include <boost/bimap.hpp>

#include <nil/blueprint/zkevm_bbf/types/copy_event.hpp>

#include <nil/blueprint/zkevm_bbf/util.hpp>
#include <nil/blueprint/zkevm_bbf/opcodes/stack_opcode_families.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/abstract_opcode.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/pushx.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/mload.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/mstore.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/mstore8.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/add_sub.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/div_mod.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/addmod.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/mulmod.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/bitwise.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/byte.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/cmp.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/scmp.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/calldatasize.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/calldataload.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/callvalue.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/iszero.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/mul.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/not.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/padding.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/jump.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/jumpi.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/dupx.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/sdiv_smod.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/return.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/err0.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/err1.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/signextend.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/sload.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/sstore.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/tload.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/tstore.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/shl.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/shr.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/sar.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/swapx.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/pop.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/eq.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/calldatacopy.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/codecopy.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/stop.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/exp.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/keccak.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/mcopy.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/returndatasize.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/returndatacopy.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/call.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/delegatecall.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/staticcall.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/gas.hpp>
#include "nil/blueprint/zkevm_bbf/big_field/opcodes/revert.hpp"
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/start_block.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/start_transaction.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/start_call.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/end_call.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/end_transaction.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/end_block.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/extcodesize.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/pc.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/msize.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/logx.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/address.hpp>

namespace nil {
    namespace blueprint {
        namespace bbf {
            namespace zkevm_big_field {
                template<typename BlueprintFieldType>
                std::map<zkevm_opcode, std::shared_ptr<opcode_abstract<BlueprintFieldType>>>
                get_opcode_implementations() {
                    std::map<zkevm_opcode, std::shared_ptr<opcode_abstract<BlueprintFieldType>>> opcodes;
#include <nil/blueprint/zkevm_bbf/opcodes/common_registry.inc>

                    opcodes[zkevm_opcode::EXP] = std::make_shared<zkevm_exp_operation<BlueprintFieldType>>();
                    opcodes[zkevm_opcode::SLT] = std::make_shared<zkevm_scmp_operation<BlueprintFieldType>>(
                        scmp_type::C_SLT);
                    opcodes[zkevm_opcode::SGT] = std::make_shared<zkevm_scmp_operation<BlueprintFieldType>>(
                        scmp_type::C_SGT);
                    opcodes[zkevm_opcode::EQ] = std::make_shared<zkevm_eq_operation<BlueprintFieldType>>();
                    opcodes[zkevm_opcode::KECCAK256] = std::make_shared<zkevm_keccak_operation<BlueprintFieldType>>();

                    opcodes[zkevm_opcode::SLOAD] = std::make_shared<zkevm_sload_operation<BlueprintFieldType>>();
                    opcodes[zkevm_opcode::SSTORE] = std::make_shared<zkevm_sstore_operation<BlueprintFieldType>>();

                    opcodes[zkevm_opcode::TLOAD] = std::make_shared<zkevm_tload_operation<BlueprintFieldType>>();
                    opcodes[zkevm_opcode::TSTORE] = std::make_shared<zkevm_tstore_operation<BlueprintFieldType>>();

                    opcodes[zkevm_opcode::CALLDATACOPY] = std::make_shared<zkevm_calldatacopy_operation<
                        BlueprintFieldType>>();

                    opcodes[zkevm_opcode::MCOPY] = std::make_shared<zkevm_mcopy_operation<BlueprintFieldType>>();
                    opcodes[zkevm_opcode::RETURNDATACOPY] = std::make_shared<zkevm_returndatacopy_operation<
                        BlueprintFieldType>>();

                    opcodes[zkevm_opcode::RETURNDATASIZE] = std::make_shared<zkevm_returndatasize_operation<
                        BlueprintFieldType>>();

                    zkevm_common::register_log_family<zkevm_logx_operation<BlueprintFieldType>>(opcodes);

                    opcodes[zkevm_opcode::REVERT] = std::make_shared<zkevm_revert_operation<BlueprintFieldType>>();

                    opcodes[zkevm_opcode::err1] = std::make_shared<zkevm_err1_operation<BlueprintFieldType>>();
                    // This is the packed registry. The authenticated-call overload builds the limb registry
                    // and its bytecode, chronology, copy and frame tables as a single execution relation.
                    opcodes[zkevm_opcode::end_call] = std::make_shared<zkevm_end_call_operation<BlueprintFieldType>>();
                    return opcodes;
                }

                template<typename FieldType>
                const std::vector<zkevm_opcode> &get_opcode_selector_list() {
                    static const auto selectors = [] {
                        std::vector<zkevm_opcode> result;
                        for (const auto &[opcode, implementation]: get_opcode_implementations<FieldType>()) {
                            result.push_back(opcode);
                        }
                        return result;
                    }();
                    return selectors;
                }

                template<typename FieldType>
                std::size_t opcode_selector_index(std::size_t number) {
                    static const auto indices = [] {
                        std::map<std::size_t, std::size_t> result;
                        const auto &selectors = get_opcode_selector_list<FieldType>();
                        for (std::size_t i = 0; i < selectors.size(); ++i) {
                            result.emplace(opcode_to_number(selectors[i]), i);
                        }
                        return result;
                    }();
                    const auto it = indices.find(number);
                    if (it == indices.end()) {
                        throw std::invalid_argument("Unsupported big-field zkEVM opcode " + std::to_string(number));
                    }
                    return it->second;
                }
            }
        }
    }
} // namespace nil::blueprint::bbf::zkevm_big_field
