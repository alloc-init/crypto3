//---------------------------------------------------------------------------//
// Copyright (c) 2024 Alexey Yashunsky <a.yashunsky@nil.foundation>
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
// The above copyright error_gasice and this permission error_gasice shall be included in all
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

#include <cstddef>
#include <stdexcept>
#include <vector>

#include <nil/blueprint/zkevm_bbf/small_field/opcodes/abstract_opcode.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/rw_256.hpp>
#include <nil/blueprint/zkevm_bbf/types/opcode_exception_rules.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename FieldType, GenerationStage stage, zkevm_opcode reason>
    class zkevm_exception_halt_bbf : generic_component<FieldType, stage> {
        using typename generic_component<FieldType, stage>::context_type;
        using typename generic_component<FieldType, stage>::TYPE;
        using generic_component<FieldType, stage>::allocate;
        using generic_component<FieldType, stage>::constrain;
        using generic_component<FieldType, stage>::lookup;

        static std::vector<TYPE> state_header_lookup(TYPE call_id, state_call_context_fields field, TYPE low,
                                                     TYPE high = TYPE(0)) {
            // The state table uses 10 address limbs, 16 key limbs, and three 16-limb values.
            const std::size_t index = std::size_t(field);
            std::vector<TYPE> row = {TYPE(1), TYPE(std::size_t(rw_operation_type::state_call_context)), call_id};
            row.resize(12, TYPE(0));
            row.emplace_back(index);
            row.resize(30, TYPE(0));
            row.push_back(call_id + index);
            row.emplace_back(0);    // Read-only header.
            for (std::size_t i = 0; i < 3; ++i) {
                row.resize(row.size() + 14, TYPE(0));
                row.push_back(high);
                row.push_back(low);
            }
            return row;
        }

    public:
        zkevm_exception_halt_bbf(context_type &context, const opcode_input_type<FieldType, stage> &state,
                                 bool prove_rollback = false) : generic_component<FieldType, stage>(context, false) {
            constexpr bool copy_fault = reason == zkevm_opcode::error_codecopy ||
                                        reason == zkevm_opcode::error_calldatacopy ||
                                        reason == zkevm_opcode::error_mcopy;
            constexpr bool memory_fault = reason == zkevm_opcode::error_mload || reason == zkevm_opcode::error_mstore ||
                                          reason == zkevm_opcode::error_mstore8;
            constexpr bool sstore_fault = reason == zkevm_opcode::error_sstore;
            constexpr std::size_t row = sstore_fault                                                    ? 3 :
                                        copy_fault || memory_fault || reason == zkevm_opcode::error_exp ? 2 :
                                                                                                          0;
            TYPE depth, is_nested, depth_inverse;
            if constexpr (stage == GenerationStage::assignment) {
                depth = state.depth();
                is_nested = state.depth() != 2;
                depth_inverse = state.depth() == 2 ? TYPE(0) : (depth - 2).inversed();
            }
            allocate(depth, 0, 0);
            allocate(is_nested, 5, 0);
            allocate(depth_inverse, 32, 0);
            constrain((depth - 2) * (1 - is_nested));
            constrain((depth - 2) * depth_inverse - is_nested);

            TYPE opcode;
            if constexpr (reason == zkevm_opcode::error_codecopy) {
                opcode = opcode_to_number(zkevm_opcode::CODECOPY);
            } else if constexpr (reason == zkevm_opcode::error_calldatacopy) {
                opcode = opcode_to_number(zkevm_opcode::CALLDATACOPY);
            } else if constexpr (reason == zkevm_opcode::error_mcopy) {
                opcode = opcode_to_number(zkevm_opcode::MCOPY);
            } else if constexpr (reason == zkevm_opcode::error_exp) {
                opcode = opcode_to_number(zkevm_opcode::EXP);
            } else if constexpr (sstore_fault) {
                opcode = opcode_to_number(zkevm_opcode::SSTORE);
            } else if constexpr (memory_fault) {
                opcode = opcode_to_number(reason == zkevm_opcode::error_mload  ? zkevm_opcode::MLOAD :
                                          reason == zkevm_opcode::error_mstore ? zkevm_opcode::MSTORE :
                                                                                 zkevm_opcode::MSTORE8);
            } else if constexpr (reason == zkevm_opcode::INVALID) {
                opcode = opcode_to_number(zkevm_opcode::INVALID);
            } else {
                TYPE static_gas, required_stack, deficit;
                if constexpr (stage == GenerationStage::assignment) {
                    const auto byte = state.additional_input();
                    if (byte > 255) {
                        throw std::invalid_argument("Exceptional halt requires a triggering opcode byte");
                    }
                    const auto rule = get_opcode_exception_rule(std::size_t(byte));
                    const auto available = reason == zkevm_opcode::error_gas ? state.gas() : state.stack_size();
                    const auto required = reason == zkevm_opcode::error_gas ? rule.static_gas : rule.stack_items;
                    if (available >= required) {
                        throw std::invalid_argument("Trace does not satisfy the exceptional halt precondition");
                    }
                    opcode = byte;
                    static_gas = rule.static_gas;
                    required_stack = rule.stack_items;
                    deficit = required - available - 1;
                }
                allocate(opcode, 1, 0);
                allocate(static_gas, 2, 0);
                allocate(required_stack, 3, 0);
                allocate(deficit, 4, 0);
                lookup({opcode, static_gas, required_stack}, "zkevm_opcode_exception/full");
                lookup(deficit, "chunk_16_bits/full");

                if constexpr (stage == GenerationStage::constraints) {
                    if constexpr (reason == zkevm_opcode::error_gas) {
                        lookup(state.gas(row), "chunk_16_bits/full");
                        lookup(state.stack_size(row) - required_stack, "chunk_16_bits/full");
                        constrain(state.gas(row) + deficit + 1 - static_gas);
                    } else {
                        constrain(state.stack_size(row) + deficit + 1 - required_stack);
                    }
                }
            }

            constexpr std::size_t reads = sstore_fault                                        ? 4 :
                                          copy_fault                                          ? 3 :
                                          reason == zkevm_opcode::error_mload                 ? 1 :
                                          (memory_fault || reason == zkevm_opcode::error_exp) ? 2 :
                                                                                                0;
            TYPE modified_low = 0, modified_high = 0, last_low = 0, last_high = 0;
            TYPE rollback_count = 0;
            if (prove_rollback) {
                constexpr std::size_t radix = 1u << 16;
                TYPE has_rollback {}, count_inverse {}, rw_before {};
                if constexpr (stage == GenerationStage::assignment) {
                    const auto count = state.modified_items_amount();
                    const auto last = count == 0 ? 0 : state.rw_counter() + reads + count - 1;
                    modified_low = count % radix;
                    modified_high = count / radix;
                    last_low = last % radix;
                    last_high = last / radix;
                    has_rollback = count != 0;
                    count_inverse = count == 0 ? TYPE(0) : TYPE(count).inversed();
                    rw_before = state.rw_counter();
                } else {
                    rw_before = state.rw_counter(row);
                }
                allocate(modified_low, 6, 0);
                allocate(modified_high, 7, 0);
                allocate(last_low, 8, 0);
                allocate(last_high, 9, 0);
                allocate(has_rollback, 10, 0);
                allocate(count_inverse, 31, 0);
                for (const auto &limb : {modified_low, modified_high, last_low, last_high}) {
                    lookup(limb, "chunk_16_bits/full");
                }
                lookup(TYPE(511) - modified_high, "chunk_16_bits/full");
                lookup(TYPE(511) - last_high, "chunk_16_bits/full");
                rollback_count = modified_low + radix * modified_high;
                constrain(rollback_count * count_inverse - has_rollback);
                constrain(rollback_count * (1 - has_rollback));
                constrain(last_low + radix * last_high - has_rollback * (rw_before + reads + rollback_count - 1));
            }

            if constexpr (stage == GenerationStage::constraints) {
                using rw = rw_256_table<FieldType, stage>;
                const TYPE call_id = state.call_id(row);
                const TYPE bytecode_id = state.bytecode_id(row);
                lookup({TYPE(2), state.pc(row), opcode, TYPE(1), bytecode_id}, "zkevm_bytecode");
                lookup(state.stack_size(row), "chunk_16_bits/full");
                lookup(1024 - state.stack_size(row), "chunk_16_bits/full");
                // The input generator counts a block frame before the root transaction frame.
                lookup(depth - 2, "chunk_16_bits/full");
                lookup(1025 - depth, "chunk_16_bits/full");
                lookup(
                    rw::call_context_read_only_one_chunk_lookup(call_id, std::size_t(call_context_field::depth), depth),
                    "zkevm_rw_256");
                for (auto field : {call_context_field::call_context_value, call_context_field::call_status,
                                   call_context_field::returndata_size}) {
                    lookup(rw::call_context_read_only_one_chunk_lookup(call_id, std::size_t(field), TYPE(0)),
                           "zkevm_rw_256");
                }
                lookup(state_header_lookup(call_id, state_call_context_fields::modified_items, modified_low,
                                           modified_high),
                       "zkevm_state_opcode");
                if (prove_rollback) {
                    lookup(state_header_lookup(call_id, state_call_context_fields::end_call_rw_id, last_low, last_high),
                           "zkevm_state_opcode");
                }
                lookup(state_header_lookup(call_id, state_call_context_fields::is_reverted, TYPE(1)),
                       "zkevm_state_opcode");

                const TYPE end_tx = opcode_to_number(zkevm_opcode::end_transaction);
                const TYPE end_call = opcode_to_number(zkevm_opcode::end_call);
                constrain(state.opcode_next() - end_tx - is_nested * (end_call - end_tx));
                constrain(state.call_id_next() - call_id);
                constrain(state.bytecode_id_next() - bytecode_id);
                constrain(state.pc_next() - is_nested * state.pc(row));
                constrain(state.stack_size_next() - is_nested * state.stack_size(row));
                constrain(state.memory_size_next() - is_nested * state.memory_size(row));
                constrain(state.rw_counter_next() - state.rw_counter(row) - reads - rollback_count);
                constrain(state.gas_next());
            }
        }
    };

    template<typename FieldType, zkevm_opcode reason>
    class zkevm_exception_halt_operation : public opcode_abstract<FieldType> {
        bool prove_rollback;

    public:
        explicit zkevm_exception_halt_operation(bool prove_rollback = false) : prove_rollback(prove_rollback) {
        }

        std::size_t rows_amount() override {
            return 1;
        }

        void fill_context(typename generic_component<FieldType, GenerationStage::assignment>::context_type &context,
                          const opcode_input_type<FieldType, GenerationStage::assignment> &state) override {
            zkevm_exception_halt_bbf<FieldType, GenerationStage::assignment, reason> operation(context, state,
                                                                                               prove_rollback);
        }

        void fill_context(typename generic_component<FieldType, GenerationStage::constraints>::context_type &context,
                          const opcode_input_type<FieldType, GenerationStage::constraints> &state) override {
            zkevm_exception_halt_bbf<FieldType, GenerationStage::constraints, reason> operation(context, state,
                                                                                                prove_rollback);
        }
    };

    template<typename FieldType>
    using zkevm_error_gas_operation = zkevm_exception_halt_operation<FieldType, zkevm_opcode::error_gas>;

    template<typename FieldType>
    using zkevm_error_stack_operation = zkevm_exception_halt_operation<FieldType, zkevm_opcode::error_stack>;

    template<typename FieldType>
    using zkevm_invalid_operation = zkevm_exception_halt_operation<FieldType, zkevm_opcode::INVALID>;
}    // namespace nil::blueprint::bbf::zkevm_small_field
