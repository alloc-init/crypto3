//---------------------------------------------------------------------------//
// Copyright (c) 2024 Elena Tatuzova <e.tatuzova@nil.foundation>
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

#include <nil/blueprint/zkevm_bbf/opcodes/one_row.hpp>

#include <nil/blueprint/zkevm_bbf/opcodes/storage.hpp>
#include <nil/blueprint/zkevm_bbf/input_generators/basic_evm.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/error_gas.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/storage_provenance.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/state.hpp>

#include <numeric>
#include <algorithm>

#include <nil/blueprint/zkevm_bbf/small_field/opcodes/abstract_opcode.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    struct sstore_mode {
        bool publish_access, prove_rollback, out_of_gas;
    };

    template<typename FieldType, GenerationStage stage>
    class zkevm_sstore_bbf : generic_component<FieldType, stage> {
        using typename generic_component<FieldType, stage>::context_type;
        using generic_component<FieldType, stage>::allocate;
        using generic_component<FieldType, stage>::copy_constrain;
        using generic_component<FieldType, stage>::constrain;
        using generic_component<FieldType, stage>::lookup;
        using generic_component<FieldType, stage>::lookup_table;

    public:
        using typename generic_component<FieldType, stage>::TYPE;
        using value_type = typename FieldType::value_type;
        constexpr static const value_type two_128 = 0x100000000000000000000000000000000_cppui_modular254;

        zkevm_sstore_bbf(context_type &context_object, const opcode_input_type<FieldType, stage> &current_state,
                         sstore_mode mode) : generic_component<FieldType, stage>(context_object, false) {
            std::array<TYPE, 16> key;
            std::array<TYPE, 16> V;
            std::array<TYPE, 16> previous_V;
            std::array<TYPE, 16> initial_V;
            std::array<TYPE, 10> call_context_address;
            TYPE is_cold;     // Not accessed during the transaction (should be reverted after revert)
            TYPE is_clean;    // Previous value is equal to initial value (value before transaction)
            std::array<TYPE, 16> clean_chunks;
            TYPE clean_chunks_sum_inv;
            TYPE was_zero;
            TYPE chunks_sum_inv;
            TYPE is_equal;    // Previous value is equal to current value
            std::array<TYPE, 16> equal_chunks;
            TYPE equal_chunks_sum_inv;

            if constexpr (stage == GenerationStage::assignment) {
                if (mode.prove_rollback && (current_state.stack_size() < 2 || current_state.stack_size() > 1024)) {
                    throw std::invalid_argument("SSTORE requires two stack operands within the stack limit");
                }
                const zkevm_common::storage_write slot(current_state);
                auto key_chunks = w_to_16(slot.key);
                auto call_context_address_chunks = w_to_16(slot.address);
                auto v_chunks = w_to_16(slot.replacement);
                auto previous_v_chunks = w_to_16(slot.current);
                auto initial_v_chunks = w_to_16(slot.original);

                for (std::size_t i = 0; i < 10; i++)
                    call_context_address[i] = call_context_address_chunks[i + 6];

                TYPE equal_chunks_sum;
                TYPE clean_chunks_sum;
                TYPE chunks_sum;
                for (std::size_t i = 0; i < 16; i++) {
                    key[i] = key_chunks[i];
                    V[i] = v_chunks[i];
                    previous_V[i] = previous_v_chunks[i];
                    initial_V[i] = initial_v_chunks[i];
                    clean_chunks[i] = initial_v_chunks[i] > previous_v_chunks[i] ?
                                          initial_v_chunks[i] - previous_v_chunks[i] :
                                          previous_v_chunks[i] - initial_v_chunks[i];
                    equal_chunks[i] = previous_v_chunks[i] > v_chunks[i] ? previous_v_chunks[i] - v_chunks[i] :
                                                                           v_chunks[i] - previous_v_chunks[i];
                    clean_chunks_sum += clean_chunks[i];
                    equal_chunks_sum += equal_chunks[i];
                    chunks_sum += previous_V[i];
                }
                clean_chunks_sum_inv = clean_chunks_sum == 0 ? 0 : clean_chunks_sum.inversed();
                equal_chunks_sum_inv = equal_chunks_sum == 0 ? 0 : equal_chunks_sum.inversed();
                chunks_sum_inv = chunks_sum == 0 ? 0 : chunks_sum.inversed();
                is_cold = 1 - slot.warm;
                was_zero = slot.flags.was_zero;
                is_clean = slot.flags.clean;
                is_equal = slot.flags.equal;

                BOOST_LOG_TRIVIAL(trace) << "\tKey = " << current_state.stack_top()
                                         << " value = " << current_state.stack_top(1) << std::endl;
            }

            // TYPE previous_V_sum_expr;
            for (std::size_t i = 0; i < 10; i++) {
                allocate(call_context_address[i], i, 1);
            }

            TYPE equal_chunks_sum;
            TYPE clean_chunks_sum;
            TYPE chunks_sum;
            for (std::size_t i = 0; i < 16; i++) {
                allocate(key[i], i, 0);
                allocate(V[i], i + 16, 0);
                allocate(previous_V[i], i + 32, 0);
                allocate(equal_chunks[i], i + 16, 1);
                allocate(initial_V[i], i, 2);
                allocate(clean_chunks[i], i + 16, 2);

                constrain((clean_chunks[i] - initial_V[i] + previous_V[i]) *
                          (clean_chunks[i] - previous_V[i] + initial_V[i]));
                // clean_chunks[i] = |initial_V[i] - previous_V[i]|
                constrain((equal_chunks[i] - previous_V[i] + V[i]) * (equal_chunks[i] - V[i] + previous_V[i]));
                // equal_chunks[i] = |previous_V[i] - V[i]|

                clean_chunks_sum += clean_chunks[i];
                equal_chunks_sum += equal_chunks[i];
                chunks_sum += previous_V[i];
            }
            allocate(is_cold, 32, 1);
            allocate(is_clean, 33, 1);
            allocate(was_zero, 34, 1);
            allocate(is_equal, 35, 1);
            allocate(chunks_sum, 36, 1);
            allocate(chunks_sum_inv, 37, 1);
            allocate(equal_chunks_sum_inv, 38, 1);
            allocate(clean_chunks_sum_inv, 39, 1);

            constrain(is_cold * (1 - is_cold));

            constrain(is_clean * (1 - is_clean));
            constrain(clean_chunks_sum * clean_chunks_sum_inv + is_clean - 1);
            constrain(is_clean * clean_chunks_sum);
            constrain(is_clean * clean_chunks_sum_inv);

            constrain(is_equal * (1 - is_equal));
            constrain(equal_chunks_sum * equal_chunks_sum_inv + is_equal - 1);
            constrain(is_equal * equal_chunks_sum);
            constrain(is_equal * equal_chunks_sum_inv);

            constrain(was_zero * (1 - was_zero));
            constrain(chunks_sum * chunks_sum_inv + was_zero - 1);
            constrain(was_zero * chunks_sum);
            constrain(was_zero * chunks_sum_inv);

            TYPE gas_cost = sstore_cost(is_cold, is_clean, is_equal, was_zero);
            allocate(gas_cost, 40, 2);

            if constexpr (stage == GenerationStage::assignment) {
                BOOST_LOG_TRIVIAL(trace) << "\tGas cost = " << gas_cost << std::endl;
            }

            if (mode.prove_rollback) {
                // Clean writes that change the slot cost at least 2900. Every other
                // write costs at most 2200 and needs at least 2301 gas to pass the sentry.
                const TYPE minimum_gas = 2301 + is_clean * (1 - is_equal) * (gas_cost - 2301);
                constexpr std::size_t radix = 1u << 16;
                TYPE low {}, high {};
                if constexpr (stage == GenerationStage::assignment) {
                    const auto required = static_cast<std::size_t>(minimum_gas.to_integral());
                    const auto gas = current_state.gas();
                    if (gas >= MAX_ZKEVM_GAS_BOUND || (gas < required) != mode.out_of_gas) {
                        throw std::invalid_argument("SSTORE outcome disagrees with the tariff or stipend");
                    }
                    const auto distance = mode.out_of_gas ? required - gas - 1 : gas - required;
                    low = distance % radix;
                    high = distance / radix;
                }
                allocate(low, 10, 1);
                lookup(low, "chunk_16_bits/full");
                if (!mode.out_of_gas) {
                    allocate(high, 11, 1);
                    lookup(high, "chunk_16_bits/full");
                    lookup(TYPE((MAX_ZKEVM_GAS_BOUND - 1) / radix) - high, "chunk_16_bits/full");
                }
                if constexpr (stage == GenerationStage::constraints) {
                    lookup(current_state.stack_size(1) - 2, "chunk_16_bits/full");
                    lookup(1024 - current_state.stack_size(1), "chunk_16_bits/full");
                    if (mode.out_of_gas) {
                        constrain(current_state.gas(1) + low + 1 - minimum_gas);
                    } else {
                        constrain(current_state.gas(1) - minimum_gas - low - radix * high);
                    }
                }
            }
            if (mode.out_of_gas) {
                // Relay the key from row 0 so every equality spans at most two rotations.
                auto observed_key = key;
                for (std::size_t i = 0; i < observed_key.size(); ++i)
                    allocate(observed_key[i], 41 + i, 2);
                publish_storage_access(context_object, 3, call_context_address, observed_key);
            } else if (mode.publish_access || mode.prove_rollback) {
                publish_storage_access(context_object, 2, call_context_address, key);
            }
            if (mode.out_of_gas) {
                // The last row exports address and key in columns 32..58 (except 40).
                // Keep the common halt's unbounded depth inverse outside that export.
                std::vector<std::size_t> columns(33);
                std::iota(columns.begin(), columns.end(), 0);
                columns.back() = 59;
                auto halt_context = context_object.subcontext(columns, 3, 1);
                zkevm_exception_halt_bbf<FieldType, stage, zkevm_opcode::error_sstore> halt(halt_context, current_state,
                                                                                            true);
            }
            // Every profile uses these nonnegative differences to price the write.
            for (std::size_t i = 0; i < 16; ++i) {
                lookup(clean_chunks[i], "chunk_16_bits/full");
                lookup(equal_chunks[i], "chunk_16_bits/full");
            }
            if constexpr (stage == GenerationStage::constraints) {
                if (!mode.out_of_gas) {
                    zkevm_common::storage_transition(context_object, current_state, 2, 2, gas_cost);
                }

                // 1. Read call_context_address from call_context
                lookup(rw_256_table<FieldType, stage>::call_context_read_only_16_bit_lookup(
                           current_state.call_id(0),
                           std::size_t(call_context_field::call_context_address),
                           call_context_address),
                       "zkevm_rw_256");

                // 2. Read key from stack
                lookup(rw_256_table<FieldType, stage>::stack_16_bit_lookup(current_state.call_id(0),
                                                                           current_state.stack_size(0) - 1,
                                                                           current_state.rw_counter(0),
                                                                           TYPE(0),    // is_write
                                                                           key),
                       "zkevm_rw_256");

                // 3. Read value from stack
                lookup(rw_256_table<FieldType, stage>::stack_16_bit_lookup(current_state.call_id(0),
                                                                           current_state.stack_size(0) - 2,
                                                                           current_state.rw_counter(0) + 1,
                                                                           TYPE(0),    // is_write
                                                                           V),
                       "zkevm_rw_256");

                // 4. Check access list
                lookup(state_table<FieldType, stage>::access_list_lookup(current_state.call_id(0),
                                                                         call_context_address,
                                                                         TYPE(0),    // field
                                                                         key,
                                                                         current_state.rw_counter(0) + 2,
                                                                         mode.out_of_gas ? TYPE(1 - is_cold) : TYPE(1),
                                                                         1 - is_cold,    // previous_value
                                                                         TYPE(0),        // initial_value
                                                                         !mode.out_of_gas),
                       "zkevm_state_opcode");

                using table = state_table<FieldType, stage>;
                const TYPE call = current_state.call_id(0), rw = current_state.rw_counter(0) + 3;
                if (mode.out_of_gas) {
                    lookup(table::storage_read_lookup(call, call_context_address, key, rw, previous_V, initial_V),
                           "zkevm_state_opcode");
                } else {
                    lookup(table::storage_write_lookup(call, call_context_address, key, rw, V, previous_V, initial_V),
                           "zkevm_state_opcode");
                }
            }
        }
    };

    template<typename Field>
    class zkevm_sstore_operation
        : public zkevm_common::mode_component_opcode<opcode_abstract<Field>, zkevm_sstore_bbf, 3, sstore_mode> {
        using base = zkevm_common::mode_component_opcode<opcode_abstract<Field>, zkevm_sstore_bbf, 3, sstore_mode>;

    public:
        explicit zkevm_sstore_operation(bool publish_access = false, bool prove_rollback = false) :
            base({publish_access, prove_rollback, false}) {
        }
    };

    template<typename Field>
    class zkevm_error_sstore_operation
        : public zkevm_common::mode_component_opcode<opcode_abstract<Field>, zkevm_sstore_bbf, 4, sstore_mode> {
        using base = zkevm_common::mode_component_opcode<opcode_abstract<Field>, zkevm_sstore_bbf, 4, sstore_mode>;

    public:
        zkevm_error_sstore_operation() : base({true, true, true}) {
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_small_field
