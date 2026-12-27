//---------------------------------------------------------------------------//
// Copyright (c) 2024 Dmitrii Tabalin <d.tabalin@nil.foundation>
// Copyright (c) 2024 Alexey Yashunsky <a.yashunsky@nil.foundation>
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

#include <functional>
#include <numeric>
#include <optional>
#include <sstream>
#include <stdexcept>

#include <nil/crypto3/zk/snark/arithmetization/plonk/constraint_system.hpp>
#include <nil/crypto3/zk/snark/arithmetization/plonk/table_description.hpp>

#include <nil/blueprint/blueprint/plonk/assignment.hpp>
#include <nil/blueprint/blueprint/plonk/circuit.hpp>
#include <nil/blueprint/component.hpp>

#include <nil/blueprint/bbf/generic.hpp>
#include <nil/blueprint/zkevm_bbf/opcodes/workspace.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/circuits/bytecode_with_keccak.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/circuits/exp.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/circuits/rw.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/bytecode.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/rw_8.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/rw_256.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/state.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/selected_storage.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/root_call_entry.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/receipt_logs.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/static_call_result.hpp>
#include <nil/blueprint/zkevm_bbf/types/receipt_log_rules.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/copy.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/call_copy.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/call_frames.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/precompiles/identity_calls.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/zkevm_opcodes.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/zkevm_state_vars.hpp>

#include <nil/blueprint/zkevm_bbf/types/zkevm_state.hpp>
#include <nil/blueprint/zkevm_bbf/types/execution_block_hashes.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    enum class block_context_mode { disabled, public_input };

    struct execution_block_options {
        block_context_mode context;
        std::size_t block_hash_queries;

        constexpr execution_block_options(block_context_mode mode = block_context_mode::disabled,
                                          std::size_t queries = 0) : context(mode), block_hash_queries(queries) {
        }
        constexpr bool operator==(block_context_mode mode) const {
            return context == mode;
        }
    };

    struct call_frame_limits {
        std::size_t frames = 0;
        std::size_t copy_rows = 1;
        std::size_t identity_calls = 0;
        std::size_t identity_input_size = 0;
        bool prove_state_rollback = false;
        std::optional<std::vector<ethereum_receipt_log_shape>> receipt_logs = std::nullopt;
        receipt_log_rules log_rules = receipt_log_rules::nil_evmpp;
        std::optional<evm_execution_protocol> static_calls;
        std::size_t static_input_bytes = 0, static_return_bytes = 0;

        bool memory_copy_enabled() const {
            constexpr std::size_t mcopy = 0x5e;
            return copy_rows > 1 && execution_opcode_available(log_rules, mcopy) &&
                   (!static_calls || execution_opcode_available(*static_calls, mcopy));
        }
        zkevm_opcode direct_opcode = zkevm_opcode::STATICCALL;
        bool prove_memory_oog = false;
    };

    template<typename FieldType, GenerationStage stage>
    class zkevm : public generic_component<FieldType, stage> {
        using typename generic_component<FieldType, stage>::context_type;
        using generic_component<FieldType, stage>::allocate;
        using generic_component<FieldType, stage>::constrain;
        using generic_component<FieldType, stage>::lookup;
        using generic_component<FieldType, stage>::lookup_table;

    protected:
        using AuthenticatedBytecode = bytecode_with_keccak<FieldType, stage>;
        using ReceiptLogs = receipt_logs<FieldType, stage>;
        using StaticResult = static_call_result_table<FieldType, stage>;
        using RuntimeKeccak = zkevm_keccak<FieldType, stage, false, true>;

        struct bytecode_authentication_limits {
            std::size_t keccak_blocks;
            std::size_t bytecodes;
        };

    public:
        // The generic executor and its authenticated variant share portable
        // verification keys with independently constructed prover/verifier circuits.
        static constexpr bool reproducible_setup = true;
        using state = state_vars<FieldType, stage>;

        using typename generic_component<FieldType, stage>::table_params;
        using typename generic_component<FieldType, stage>::TYPE;

        using val = typename FieldType::value_type;

        using BytecodeTable = bytecode_table<FieldType, stage>;
        // using KeccakTable = keccak_table<FieldType, stage>;
        using RW8Table = rw_8_table<FieldType, stage>;
        using RW256Table = rw_256_table<FieldType, stage>;
        using ReadWrite = rw<FieldType, stage>;
        using SelectedStorage = selected_storage<FieldType, stage>;
        using StateTable = state_table<FieldType, stage>;
        using Exponentiation = exponentiation<FieldType, stage>;
        using CopyTable = copy_table<FieldType, stage>;
        using CallFrames = call_frames<FieldType, stage>;
        using CallCopy = call_copy<FieldType, stage>;
        using IdentityCalls = precompiles::identity_calls<FieldType, stage>;

        struct input_type {
            TYPE rlc_challenge;
            BytecodeTable::input_type bytecodes;
            // KeccakTable::private_input_type keccak_buffers;
            typename std::conditional<stage == GenerationStage::assignment, short_rw_operations_vector,
                                      std::nullptr_t>::type rw_operations;
            StateTable::input_type state_operations;
            std::conditional_t<stage == GenerationStage::assignment, std::vector<copy_event>, std::monostate>
                copy_events;
            std::conditional_t<stage == GenerationStage::assignment, std::vector<zkevm_state>, std::monostate>
                zkevm_states;
            typename ReadWrite::timeline_table_type::input_type timeline;
            typename IdentityCalls::input_type identity_calls;
            std::optional<std::array<TYPE, execution_block_context::limb_count>> block_context;
            std::optional<typename SelectedStorage::public_bytes> storage_change;
            decltype(typename ReadWrite::input_type {}.call_state_data) call_state_data {};
            std::optional<std::array<TYPE, execution_code_identity::field_count>> root_code;
            std::optional<std::vector<TYPE>> root_entry;
            std::optional<std::vector<TYPE>> receipt_logs;
            std::optional<std::vector<TYPE>> static_result;
            std::vector<std::array<TYPE, block_hash_record_limbs>> block_hash_records;
        };

        static constexpr std::size_t gas_columns = 2;
        static constexpr std::size_t frame_rw_columns = 4;
        static constexpr std::size_t lastcall_write_columns = 4;
        static constexpr std::size_t rw_high_bound = 511;

        static void check_limits(std::size_t max_zkevm_rows, call_frame_limits calls, std::size_t max_read_write_rows,
                                 std::size_t runtime_keccak_blocks, execution_block_options block_mode,
                                 std::size_t max_state) {
            if (calls.direct_opcode != zkevm_opcode::STATICCALL &&
                (calls.direct_opcode != zkevm_opcode::CALL || !calls.static_calls))
                throw std::invalid_argument("The authenticated direct-call profile requires CALL or STATICCALL");
            if (calls.static_calls &&
                (calls.frames != 1 || max_read_write_rows == 0 || calls.static_input_bytes > MAX_ZKEVM_MEMORY_SIZE ||
                 calls.static_return_bytes > MAX_ZKEVM_MEMORY_SIZE))
                throw std::invalid_argument("STATICCALL proving requires one bounded child frame with constrained RW");
            if (!calls.static_calls && (calls.static_input_bytes || calls.static_return_bytes))
                throw std::invalid_argument("Static return capacity requires the STATICCALL profile");
            if (calls.prove_state_rollback && (max_read_write_rows == 0 || max_state < 2)) {
                throw std::invalid_argument("State rollback requires constrained state and read/write rows");
            }
            if (max_zkevm_rows <= max_opcode_height ||
                max_zkevm_rows > std::numeric_limits<std::size_t>::max() - max_opcode_height) {
                throw std::invalid_argument("Invalid zkEVM execution row capacity");
            }
            if ((calls.frames != 0 || calls.copy_rows > 1 || calls.identity_calls != 0) && max_read_write_rows == 0) {
                throw std::invalid_argument("Call frame proving requires constrained read/write rows");
            }
            if (block_mode.block_hash_queries > max_zkevm_rows) {
                throw std::invalid_argument("BLOCKHASH query count exceeds the execution row capacity");
            }
            if ((block_mode == block_context_mode::public_input || block_mode.block_hash_queries != 0) &&
                max_read_write_rows == 0) {
                throw std::invalid_argument("Public block context requires constrained read/write rows");
            }
            if (runtime_keccak_blocks != 0 && max_read_write_rows == 0) {
                throw std::invalid_argument("Runtime Keccak requires constrained read/write rows");
            }
        }

        // EXP uses one step per significant exponent bit and one step for exponent zero.
        static table_params get_minimal_requirements(std::size_t max_zkevm_rows,
                                                     std::size_t max_copy_events,
                                                     std::size_t instances_rw_8,
                                                     std::size_t instances_rw_256,
                                                     std::size_t max_exponentations,
                                                     std::size_t max_bytecode,
                                                     std::size_t max_state,
                                                     std::size_t max_exponentiation_steps = 0,
                                                     std::size_t max_read_write_rows = 0,
                                                     call_frame_limits calls = {},
                                                     std::size_t runtime_keccak_blocks = 0,
                                                     execution_block_options block_mode = block_context_mode::disabled,
                                                     storage_proof_mode storage_mode = storage_proof_mode::disabled) {
            return get_requirements(max_zkevm_rows, max_copy_events, instances_rw_8, instances_rw_256,
                                    max_exponentations, max_bytecode, max_state, std::nullopt, max_exponentiation_steps,
                                    max_read_write_rows, calls, runtime_keccak_blocks, block_mode, storage_mode);
        }

    protected:
        static void
            check_root_entry_shape(std::size_t max_zkevm_rows, storage_proof_mode storage_mode,
                                   std::optional<std::size_t> root_calldata_size,
                                   const std::optional<std::vector<ethereum_receipt_log_shape>> &logs = std::nullopt,
                                   receipt_log_rules rules = receipt_log_rules::nil_evmpp) {
            if (logs) {
                if (!root_calldata_size || logs->size() > max_zkevm_rows / 2 || max_zkevm_rows >= FieldType::modulus ||
                    receipt_log_field_count(*logs) >= FieldType::modulus)
                    throw std::invalid_argument(
                        "Receipt log proving requires a bounded, authenticated root message-call entry");
                for (const auto &log : *logs) {
                    if (!receipt_logs_fit_protocol(rules, logs->size(), log.data_bytes))
                        throw std::invalid_argument("Logs exceed the selected protocol's receipt limits");
                    if (log.data_bytes > MAX_ZKEVM_MEMORY_SIZE)
                        throw std::invalid_argument("Receipt log data exceeds the memory proving capacity");
                }
            }
            if (storage_mode == storage_proof_mode::selected_slot_with_root_code_and_sender && !root_calldata_size) {
                throw std::invalid_argument("Public root sender requires a root message-call entry");
            }
            if (root_calldata_size &&
                (!binds_root_code(storage_mode) ||
                 *root_calldata_size > (MAX_ZKEVM_GAS_BOUND - evmpp_message_call_base_gas) / evmpp_nonzero_data_gas ||
                 max_zkevm_rows > std::numeric_limits<std::size_t>::max() - 8 - *root_calldata_size)) {
                throw std::invalid_argument(
                    "Public root entry requires a bounded, single selected account code execution");
            }
        }

        static std::size_t block_hash_public_start(execution_block_options options, storage_proof_mode storage_mode,
                                                   const call_frame_limits &calls,
                                                   std::optional<std::size_t> root_calldata_size) {
            std::size_t start =
                1 + (options == block_context_mode::public_input ? execution_block_context::limb_count : 0);
            if (storage_mode != storage_proof_mode::disabled)
                start += std::tuple_size_v<typename SelectedStorage::public_bytes>;
            if (binds_root_code(storage_mode))
                start += execution_code_identity::field_count;
            if (root_calldata_size)
                start += root_call_entry_field_count(
                    *root_calldata_size, storage_mode == storage_proof_mode::selected_slot_with_root_code_and_sender);
            if (calls.receipt_logs)
                start += receipt_log_field_count(*calls.receipt_logs);
            if (options.block_hash_queries >
                (std::numeric_limits<std::size_t>::max() - start) / block_hash_record_limbs)
                throw std::invalid_argument("BLOCKHASH public table exceeds row capacity");
            return start;
        }

        static table_params get_requirements(std::size_t max_zkevm_rows, std::size_t max_copy_events,
                                             std::size_t instances_rw_8, std::size_t instances_rw_256,
                                             std::size_t max_exponentations, std::size_t max_bytecode,
                                             std::size_t max_state,
                                             std::optional<bytecode_authentication_limits> authentication,
                                             std::size_t max_exponentiation_steps, std::size_t max_read_write_rows,
                                             call_frame_limits calls, std::size_t runtime_keccak_blocks,
                                             execution_block_options block_mode, storage_proof_mode storage_mode,
                                             std::optional<std::size_t> root_calldata_size = std::nullopt) {
            check_limits(max_zkevm_rows, calls, max_read_write_rows, runtime_keccak_blocks, block_mode, max_state);
            check_root_entry_shape(max_zkevm_rows, storage_mode, root_calldata_size, calls.receipt_logs,
                                   calls.log_rules);
            const bool prove_storage = storage_mode != storage_proof_mode::disabled;
            const bool constrain_state = prove_storage || calls.prove_state_rollback;
            const auto root_copy_size = calls.copy_rows > 1 ? root_calldata_size : std::nullopt;
            if (calls.static_calls && (!authentication || prove_storage))
                throw std::invalid_argument("Direct calls require the authenticated single-call profile");
            if (prove_storage && (!authentication || max_read_write_rows == 0 || max_state < 2)) {
                throw std::invalid_argument(
                    "Selected storage requires authenticated bytecode, constrained RW and state");
            }
            const auto bytecode_params = get_bytecode_requirements(max_bytecode, authentication);
            const auto rw_params = get_read_write_requirements(max_zkevm_rows, instances_rw_8, instances_rw_256,
                                                               max_state, max_read_write_rows, constrain_state);
            const auto implemented_opcodes_amount =
                get_opcode_implementations<FieldType>(
                    max_exponentiation_steps != 0, runtime_keccak_blocks != 0, calls.frames != 0,
                    block_mode == block_context_mode::public_input, constrain_state,
                    storage_mode == storage_proof_mode::selected_slot_with_root_code_and_sender, root_copy_size,
                    calls.prove_state_rollback, calls.receipt_logs.has_value(), block_mode.block_hash_queries != 0,
                    calls.static_calls.has_value(), calls.memory_copy_enabled(), calls.direct_opcode,
                    calls.prove_memory_oog)
                    .size();
            BOOST_LOG_TRIVIAL(info) << "Implemented opcodes amount = " << implemented_opcodes_amount;
            std::size_t witness_amount =
                state::get_items_amount() + implemented_opcodes_amount + gas_columns +
                (calls.memory_copy_enabled() || calls.frames != 0 || runtime_keccak_blocks != 0 ||
                         block_mode == block_context_mode::public_input || block_mode.block_hash_queries != 0 ||
                         constrain_state ?
                     frame_rw_columns :
                     0) +
                opcode_columns_amount + bytecode_params.witnesses + rw_params.witnesses +
                std::max(CopyTable::get_witness_amount(),
                         max_read_write_rows != 0 ? 0 : StateTable::get_witness_amount(state_table_mode::opcode));
            std::size_t rows_amount =
                std::max(max_zkevm_rows,
                         std::max(max_copy_events * 2 + max_state, std::max(max_exponentations, bytecode_params.rows)));
            if (calls.receipt_logs || calls.static_calls) {
                constexpr std::size_t capacity = std::size_t(1) << 25;
                if (max_zkevm_rows > capacity || instances_rw_8 > capacity || instances_rw_256 > capacity ||
                    instances_rw_8 + instances_rw_256 == 0 ||
                    max_read_write_rows > capacity / (instances_rw_8 + instances_rw_256))
                    throw std::invalid_argument("Receipt log RW counts exceed the integer proving capacity");
                witness_amount += 2;
            }
            if (calls.static_calls) {
                witness_amount += StaticResult::columns + 1;
                rows_amount = std::max(rows_amount, std::max(max_zkevm_rows, max_read_write_rows) + 1);
                const auto start = block_hash_public_start(block_mode, storage_mode, calls, root_calldata_size) +
                                   block_hash_record_limbs * block_mode.block_hash_queries;
                rows_amount = std::max(rows_amount, start + static_call_result::fixed_fields +
                                                        calls.static_input_bytes + calls.static_return_bytes);
            }
            if (calls.receipt_logs) {
                witness_amount += ReceiptLogs::columns + 1;
                rows_amount = std::max(rows_amount, ReceiptLogs::rows(*calls.receipt_logs));
            }
            if (block_mode.block_hash_queries != 0) {
                const auto start = block_hash_public_start(block_mode, storage_mode, calls, root_calldata_size);
                witness_amount += 1 + block_hash_record_limbs;
                rows_amount = std::max(rows_amount, start + block_hash_record_limbs * block_mode.block_hash_queries);
            }
            rows_amount = std::max(rows_amount, rw_params.rows);
            const auto copies = CallCopy::get_minimal_requirements(calls.copy_rows, root_copy_size.has_value());
            const auto identities =
                IdentityCalls::get_minimal_requirements(calls.identity_calls, calls.identity_input_size);
            witness_amount += CallFrames::witnesses + copies.witnesses + identities.witnesses;
            if (calls.frames != 0) {
                witness_amount += lastcall_write_columns;
            }
            rows_amount = std::max({rows_amount, calls.frames + 1, copies.rows, identities.rows});
            if (max_exponentiation_steps != 0) {
                const auto exp = Exponentiation::get_minimal_requirements(max_exponentiation_steps);
                witness_amount += exp.witnesses;
                rows_amount = std::max(rows_amount, exp.rows);
            }
            if (runtime_keccak_blocks != 0) {
                const auto keccak = RuntimeKeccak::get_minimal_requirements(runtime_keccak_blocks);
                witness_amount += keccak.witnesses;
                rows_amount = std::max(rows_amount, keccak.rows);
            }
            if (block_mode == block_context_mode::public_input) {
                rows_amount = std::max(rows_amount, 1 + execution_block_context::limb_count);
            }
            if (prove_storage) {
                const auto prefix =
                    1 + (block_mode == block_context_mode::public_input ? execution_block_context::limb_count : 0);
                const auto code_fields = binds_root_code(storage_mode) ? execution_code_identity::field_count : 0;
                const bool with_sender = storage_mode == storage_proof_mode::selected_slot_with_root_code_and_sender;
                const auto entry_fields =
                    root_calldata_size ? root_call_entry_field_count(*root_calldata_size, with_sender) : 0;
                rows_amount =
                    std::max(rows_amount, prefix + std::tuple_size_v<typename SelectedStorage::public_bytes> +
                                              code_fields + entry_fields +
                                              (calls.receipt_logs ? receipt_log_field_count(*calls.receipt_logs) : 0));
                if (root_calldata_size) {
                    rows_amount = std::max(rows_amount,
                                           max_zkevm_rows + 7 + root_call_entry_rows(*root_calldata_size, with_sender));
                }
            }
            if (authentication || max_exponentiation_steps != 0 || max_read_write_rows != 0) {
                rows_amount = std::max(rows_amount, max_zkevm_rows + max_opcode_height - 1);
            }

            BOOST_LOG_TRIVIAL(info) << "Zkevm circuit witness_amount = " << witness_amount << " rows = " << rows_amount;
            return {.witnesses = witness_amount,
                    .public_inputs = 1,
                    .constants = bytecode_params.constants,
                    .rows = rows_amount};
        }

        static table_params get_bytecode_requirements(std::size_t max_bytecode,
                                                      std::optional<bytecode_authentication_limits>
                                                          authentication) {
            if (authentication) {
                return AuthenticatedBytecode::get_minimal_requirements(max_bytecode, authentication->keccak_blocks,
                                                                       authentication->bytecodes);
            }
            return {BytecodeTable::get_witness_amount(), 0, 0, max_bytecode};
        }

        static table_params get_read_write_requirements(std::size_t max_zkevm_rows, std::size_t instances_rw_8,
                                                        std::size_t instances_rw_256, std::size_t max_state,
                                                        std::size_t max_read_write_rows, bool constrain_state) {
            if (max_read_write_rows != 0) {
                if (max_read_write_rows < 2) {
                    throw std::invalid_argument("A constrained read/write table needs a padding row");
                }
                return ReadWrite::get_minimal_requirements(max_read_write_rows, instances_rw_8, instances_rw_256,
                                                           max_state, true, constrain_state);
            }
            return {RW8Table::get_witness_amount(instances_rw_8) + RW256Table::get_witness_amount(instances_rw_256), 0,
                    0, max_zkevm_rows};
        }

    public:
        static void allocate_public_inputs(context_type &context, input_type &input, std::size_t max_zkevm_rows,
                                           std::size_t max_copy_events, std::size_t instances_rw_8,
                                           std::size_t instances_rw_256, std::size_t max_exponentations,
                                           std::size_t max_bytecode, std::size_t max_state, std::size_t = 0,
                                           std::size_t = 0, call_frame_limits calls = {}, std::size_t = 0,
                                           execution_block_options block_mode = block_context_mode::disabled,
                                           storage_proof_mode storage_mode = storage_proof_mode::disabled,
                                           std::optional<std::size_t> root_calldata_size = std::nullopt) {
            context.allocate(input.rlc_challenge, 0, 0, column_type::public_input);
            if (block_mode == block_context_mode::public_input) {
                if constexpr (stage == GenerationStage::constraints) {
                    input.block_context.emplace();
                } else if (!input.block_context) {
                    throw std::invalid_argument(
                        "Block context execution requires the public block number and timestamp");
                }
                for (std::size_t i = 0; i < input.block_context->size(); ++i) {
                    context.allocate(input.block_context->at(i), 0, i + 1, column_type::public_input);
                }
            } else if (input.block_context) {
                throw std::invalid_argument("Public block context is disabled");
            }
            if (storage_mode != storage_proof_mode::disabled) {
                if constexpr (stage == GenerationStage::constraints)
                    input.storage_change.emplace();
                if (!input.storage_change)
                    throw std::invalid_argument("Missing selected storage public statement");
                const auto prefix = 1 + (input.block_context ? execution_block_context::limb_count : 0);
                for (std::size_t i = 0; i < input.storage_change->size(); ++i)
                    context.allocate(input.storage_change->at(i), 0, prefix + i, column_type::public_input);
            } else if (input.storage_change) {
                throw std::invalid_argument("Selected storage is disabled");
            }
            if (binds_root_code(storage_mode)) {
                if constexpr (stage == GenerationStage::constraints)
                    input.root_code.emplace();
                if (!input.root_code)
                    throw std::invalid_argument("Missing selected root code identity");
                const auto prefix =
                    1 + (input.block_context ? execution_block_context::limb_count : 0) + input.storage_change->size();
                for (std::size_t i = 0; i < input.root_code->size(); ++i)
                    context.allocate(input.root_code->at(i), 0, prefix + i, column_type::public_input);
            } else if (input.root_code) {
                throw std::invalid_argument("Selected root code identity is disabled");
            }
            if (root_calldata_size) {
                check_root_entry_shape(max_zkevm_rows, storage_mode, root_calldata_size, calls.receipt_logs,
                                       calls.log_rules);
                const auto entry_fields = root_call_entry_field_count(
                    *root_calldata_size, storage_mode == storage_proof_mode::selected_slot_with_root_code_and_sender);
                if constexpr (stage == GenerationStage::constraints)
                    input.root_entry.emplace(entry_fields);
                if (!input.root_entry || input.root_entry->size() != entry_fields)
                    throw std::invalid_argument("Public root message-call fields do not match the configured shape");
                const auto prefix = 1 + (input.block_context ? execution_block_context::limb_count : 0) +
                                    input.storage_change->size() + input.root_code->size();
                for (std::size_t i = 0; i < input.root_entry->size(); ++i)
                    context.allocate(input.root_entry->at(i), 0, prefix + i, column_type::public_input);
            } else if (input.root_entry) {
                throw std::invalid_argument("Public root transaction entry is disabled");
            }
            if (calls.receipt_logs) {
                check_root_entry_shape(max_zkevm_rows, storage_mode, root_calldata_size, calls.receipt_logs,
                                       calls.log_rules);
                const auto count = receipt_log_field_count(*calls.receipt_logs);
                if constexpr (stage == GenerationStage::constraints)
                    input.receipt_logs.emplace(count);
                if (!input.receipt_logs || input.receipt_logs->size() != count)
                    throw std::invalid_argument("Receipt log public fields do not match the configured shape");
                const auto start = 1 + (input.block_context ? execution_block_context::limb_count : 0) +
                                   input.storage_change->size() + input.root_code->size() + input.root_entry->size();
                for (std::size_t i = 0; i < count; ++i)
                    context.allocate(input.receipt_logs->at(i), 0, start + i, column_type::public_input);
            } else if (input.receipt_logs)
                throw std::invalid_argument("Receipt log profile is disabled");
            if constexpr (stage == GenerationStage::constraints)
                input.block_hash_records.resize(block_mode.block_hash_queries);
            if (input.block_hash_records.size() != block_mode.block_hash_queries)
                throw std::invalid_argument("BLOCKHASH public rows do not match the verifier's query count");
            if (block_mode.block_hash_queries != 0) {
                auto row = block_hash_public_start(block_mode, storage_mode, calls, root_calldata_size);
                for (auto &record : input.block_hash_records)
                    for (auto &limb : record)
                        context.allocate(limb, 0, row++, column_type::public_input);
            }
            if (calls.static_calls) {
                const auto size =
                    static_call_result::fixed_fields + calls.static_input_bytes + calls.static_return_bytes;
                if constexpr (stage == GenerationStage::constraints)
                    input.static_result.emplace(size);
                if (!input.static_result || input.static_result->size() != size)
                    throw std::invalid_argument("Incorrect STATICCALL public observation length");
                auto row = block_hash_public_start(block_mode, storage_mode, calls, root_calldata_size) +
                           block_mode.block_hash_queries * block_hash_record_limbs;
                for (auto &v : *input.static_result)
                    context.allocate(v, 0, row++, column_type::public_input);
            } else if (input.static_result)
                throw std::invalid_argument("STATICCALL observation requires the static profile");
        }

        zkevm(context_type &context_object,
              const input_type &input,
              std::size_t max_zkevm_rows,
              std::size_t max_copy_events,
              std::size_t instances_rw_8,
              std::size_t instances_rw_256,
              std::size_t max_exponentiations,
              std::size_t max_bytecode,
              std::size_t max_state,
              std::size_t max_exponentiation_steps = 0,
              std::size_t max_read_write_rows = 0,
              call_frame_limits calls = {},
              std::size_t runtime_keccak_blocks = 0,
              execution_block_options block_mode = block_context_mode::disabled,
              storage_proof_mode storage_mode = storage_proof_mode::disabled,
              std::optional<bytecode_authentication_limits> authentication = std::nullopt,
              std::optional<std::size_t> root_calldata_size = std::nullopt) :
            generic_component<FieldType, stage>(context_object) {
            check_limits(max_zkevm_rows, calls, max_read_write_rows, runtime_keccak_blocks, block_mode, max_state);
            check_root_entry_shape(max_zkevm_rows, storage_mode, root_calldata_size, calls.receipt_logs,
                                   calls.log_rules);
            const bool prove_storage = storage_mode != storage_proof_mode::disabled;
            const bool constrain_state = prove_storage || calls.prove_state_rollback;
            const auto root_copy_size = calls.copy_rows > 1 ? root_calldata_size : std::nullopt;
            if (calls.static_calls && (!authentication || prove_storage))
                throw std::invalid_argument("Direct calls require the authenticated single-call profile");
            if (prove_storage && (!authentication || max_read_write_rows == 0 || max_state < 2)) {
                throw std::invalid_argument(
                    "Selected storage requires authenticated bytecode, constrained RW and state");
            }
            const bool range_check_rw_counters =
                calls.memory_copy_enabled() || calls.frames != 0 || runtime_keccak_blocks != 0 ||
                block_mode == block_context_mode::public_input || block_mode.block_hash_queries != 0 || constrain_state;
            BOOST_LOG_TRIVIAL(info) << "ZKEVM small field circuit";
            const auto opcode_impls = get_opcode_implementations<FieldType>(
                max_exponentiation_steps != 0, runtime_keccak_blocks != 0, calls.frames != 0,
                block_mode == block_context_mode::public_input, constrain_state,
                storage_mode == storage_proof_mode::selected_slot_with_root_code_and_sender, root_copy_size,
                calls.prove_state_rollback, calls.receipt_logs.has_value(), block_mode.block_hash_queries != 0,
                calls.static_calls.has_value(), calls.memory_copy_enabled(), calls.direct_opcode,
                calls.prove_memory_oog);
            const auto opcode_selectors_amount = opcode_impls.size();
            std::map<zkevm_opcode, std::size_t> selector_index;
            for (const auto &[opcode, impl] : opcode_impls) {
                selector_index.emplace(opcode, selector_index.size());
            }
            std::size_t current_column = state::get_items_amount() + opcode_selectors_amount + gas_columns +
                                         (range_check_rw_counters ? frame_rw_columns : 0);
            std::vector<state> all_states(max_zkevm_rows);
            std::vector<std::array<TYPE, gas_columns>> gas_chunks(max_zkevm_rows);
            std::vector<std::array<TYPE, frame_rw_columns>> rw_chunks(range_check_rw_counters ? max_zkevm_rows : 0);
            std::vector<std::vector<TYPE>> opcode_selectors(max_zkevm_rows, std::vector<TYPE>(opcode_selectors_amount));

            std::vector<std::size_t> opcode_area;
            std::stringstream os;
            os << "Opcode_area: ";
            for (std::size_t i = 0; i < opcode_columns_amount; i++) {
                os << current_column << " ";
                opcode_area.push_back(current_column++);
            }
            BOOST_LOG_TRIVIAL(trace) << os.str();

            if (block_mode.block_hash_queries != 0) {
                std::vector<std::size_t> columns(1 + block_hash_record_limbs);
                std::iota(columns.begin(), columns.end(), current_column);
                current_column += columns.size();
                for (std::size_t row = 0; row <= block_mode.block_hash_queries; ++row) {
                    const bool active = row != 0;
                    TYPE tag {};
                    if constexpr (stage == GenerationStage::assignment)
                        tag = active ? 1 : 0;
                    allocate(tag, columns[0], row);
                    constrain(tag - (active ? 1 : 0));
                    for (std::size_t i = 0; i < block_hash_record_limbs; ++i) {
                        TYPE limb {};
                        if constexpr (stage == GenerationStage::assignment) {
                            if (active)
                                limb = input.block_hash_records.at(row - 1)[i];
                        }
                        allocate(limb, columns[i + 1], row);
                        if (active) {
                            context_object.copy_constrain(limb, input.block_hash_records.at(row - 1)[i]);
                            lookup(limb, "chunk_16_bits/full");
                        } else
                            constrain(limb);
                    }
                }
                lookup_table("zkevm_block_hashes", columns, 0, block_mode.block_hash_queries + 1);
            }

            std::vector<std::size_t> log_columns;
            std::size_t log_count_column = 0, rw_write_count_column = 0, opcode_write_count_column = 0;
            if (calls.receipt_logs) {
                log_columns.resize(ReceiptLogs::columns);
                std::iota(log_columns.begin(), log_columns.end(), current_column);
                current_column += log_columns.size();
                log_count_column = current_column++;
            }
            if (calls.receipt_logs || calls.static_calls) {
                rw_write_count_column = current_column++;
                opcode_write_count_column = current_column++;
            }

            if (block_mode == block_context_mode::public_input) {
                // Three producer rows use the opcode columns after the execution area.
                constexpr auto word_limbs = execution_block_context::word_limbs;
                constexpr auto number_limbs = execution_block_context::number_limbs;
                const std::array<std::size_t, 3> tags {0, opcode_to_number(zkevm_opcode::NUMBER),
                                                       opcode_to_number(zkevm_opcode::TIMESTAMP)};
                for (std::size_t r = 0; r < tags.size(); ++r) {
                    const auto row = max_zkevm_rows + r;
                    TYPE tag {};
                    if constexpr (stage == GenerationStage::assignment)
                        tag = tags[r];
                    allocate(tag, opcode_area[0], row);
                    constrain(tag - tags[r]);
                    for (std::size_t i = 0; i < word_limbs; ++i) {
                        const bool has_limb = r == 2 || (r == 1 && i >= word_limbs - number_limbs);
                        TYPE limb {};
                        if (has_limb) {
                            const auto index = r == 2 ? number_limbs + i : i - (word_limbs - number_limbs);
                            if constexpr (stage == GenerationStage::assignment)
                                limb = input.block_context->at(index);
                            allocate(limb, opcode_area[i + 1], row);
                            context_object.copy_constrain(limb, input.block_context->at(index));
                            lookup(limb, "chunk_16_bits/full");
                        } else {
                            allocate(limb, opcode_area[i + 1], row);
                            constrain(limb);
                        }
                    }
                }
                lookup_table("zkevm_block_context", {opcode_area.begin(), opcode_area.begin() + 1 + word_limbs},
                             max_zkevm_rows, tags.size());
            }

            if (prove_storage) {
                auto selected_context = context_object.subcontext(opcode_area, max_zkevm_rows + 4, 2);
                SelectedStorage selected(selected_context, input.storage_change.value());
            }
            const auto bytecode_params = get_bytecode_requirements(max_bytecode, authentication);
            std::vector<std::size_t> bytecode_lookup_area;
            std::stringstream bs;
            bs << "Bytecode area: ";
            for (std::size_t i = 0; i < bytecode_params.witnesses; i++) {
                bs << current_column << " ";
                bytecode_lookup_area.push_back(current_column++);
            }
            BOOST_LOG_TRIVIAL(trace) << bs.str();

            const auto rw_params = get_read_write_requirements(max_zkevm_rows, instances_rw_8, instances_rw_256,
                                                               max_state, max_read_write_rows, constrain_state);
            const auto read_write_column = current_column;
            current_column += rw_params.witnesses;

            std::size_t short_tables_column_start = current_column;
            std::vector<std::size_t> copy_lookup_area;
            std::stringstream cs;
            cs << "Copy area: ";
            for (std::size_t i = 0; i < CopyTable::get_witness_amount(); i++) {
                cs << current_column << " ";
                copy_lookup_area.push_back(current_column++);
            }
            BOOST_LOG_TRIVIAL(trace) << cs.str();

            current_column = short_tables_column_start;
            std::vector<std::size_t> state_lookup_area;
            std::stringstream ss;
            ss << "State area: ";
            for (std::size_t i = 0;
                 max_read_write_rows == 0 && i < StateTable::get_witness_amount(state_table_mode::opcode);
                 i++) {
                ss << current_column << " ";
                state_lookup_area.push_back(current_column++);
            }
            BOOST_LOG_TRIVIAL(trace) << ss.str();

            current_column =
                short_tables_column_start + std::max(CopyTable::get_witness_amount(), state_lookup_area.size());

            context_type bytecode_ct = context_object.subcontext(bytecode_lookup_area, 0, bytecode_params.rows);
            context_type copy_ct = context_object.subcontext(copy_lookup_area, 0, max_copy_events * 2);

            if (authentication) {
                // Keccak message identifiers follow the bytecode table's order.
                AuthenticatedBytecode bytecode_circuit(
                    bytecode_ct, {input.rlc_challenge, input.bytecodes, input.bytecodes}, max_bytecode,
                    authentication->keccak_blocks, authentication->bytecodes);
            } else {
                BytecodeTable bytecode_table(bytecode_ct, input.bytecodes, max_bytecode);
            }
            if (max_exponentiation_steps != 0) {
                const auto exp = Exponentiation::get_minimal_requirements(max_exponentiation_steps);
                std::vector<std::size_t> columns(exp.witnesses);
                std::iota(columns.begin(), columns.end(), current_column);
                auto exp_context = context_object.subcontext(columns, 0, exp.rows);
                typename Exponentiation::input_type exponentiations {};
                if constexpr (stage == GenerationStage::assignment) {
                    for (const auto &step : input.zkevm_states) {
                        if (step.opcode() == opcode_to_number(zkevm_opcode::EXP)) {
                            if (step.stack_size() < 2) {
                                throw std::invalid_argument("EXP requires a base and an exponent");
                            }
                            exponentiations.emplace_back(step.stack_top(), step.stack_top(1));
                        }
                    }
                }
                Exponentiation exp_circuit(exp_context, exponentiations, max_exponentiation_steps);
                current_column += exp.witnesses;
            }
            std::vector<TYPE> frame_writes((calls.receipt_logs || calls.static_calls) ? max_read_write_rows : 0);
            if (max_read_write_rows != 0) {
                // The opcode lookups now use the tables constrained by the read/write circuit.
                std::vector<std::size_t> columns(rw_params.witnesses);
                std::iota(columns.begin(), columns.end(), read_write_column);
                auto rw_context = context_object.subcontext(columns, 0, rw_params.rows);
                ReadWrite read_write(
                    rw_context, {input.rw_operations, input.timeline, input.state_operations, input.call_state_data},
                    max_read_write_rows, instances_rw_8, instances_rw_256, max_state, true, calls.frames != 0,
                    range_check_rw_counters, prove_storage, root_calldata_size.has_value(), calls.prove_state_rollback,
                    (calls.receipt_logs || calls.static_calls) ? &frame_writes : nullptr,
                    calls.static_calls.has_value());
            } else {
                std::vector<std::size_t> bytes(RW8Table::get_witness_amount(instances_rw_8));
                std::iota(bytes.begin(), bytes.end(), read_write_column);
                auto byte_context = context_object.subcontext(bytes, 0, max_zkevm_rows);
                RW8Table rw_bytes(byte_context, input.rw_operations, max_zkevm_rows, instances_rw_8);

                std::vector<std::size_t> words(RW256Table::get_witness_amount(instances_rw_256));
                std::iota(words.begin(), words.end(), read_write_column + bytes.size());
                auto word_context = context_object.subcontext(words, 0, max_zkevm_rows);
                RW256Table rw_words(word_context, input.rw_operations, max_zkevm_rows, instances_rw_256);
            }
            auto code_id = [&](const zkevm_word_type &hash) -> std::size_t {
                if constexpr (stage == GenerationStage::assignment) {
                    const auto &codes = input.bytecodes.get_data();
                    for (std::size_t index = 0; index < codes.size(); ++index) {
                        if (codes[index].second == hash) {
                            return index + 1;
                        }
                    }
                }
                return 0;
            };
            typename CallFrames::input_type frame_rows {};
            typename StaticResult::trace_data static_observation {};
            std::map<std::size_t, zkevm_call_frame> step_frames;
            if constexpr (stage == GenerationStage::assignment) {
                std::vector<zkevm_call_frame> active;
                const auto &steps = input.zkevm_states;
                const auto is = [](const auto &step, auto opcode) { return step.opcode() == opcode_to_number(opcode); };
                for (std::size_t i = 0; i < steps.size(); ++i) {
                    const auto &step = steps[i];
                    const bool is_static = is(step, zkevm_opcode::STATICCALL);
                    if (is(step, zkevm_opcode::CALL) || is_static) {
                        const std::size_t operands = is_static ? 6 : 7;
                        if (i + 2 >= steps.size() || !is(steps[i + 1], zkevm_opcode::start_call) ||
                            step.stack_size() < operands || (!is_static && step.stack_top(2) != 0)) {
                            throw std::invalid_argument("Expected a zero-value CALL entering a child frame");
                        }
                        const auto &start = steps[i + 1];
                        const auto &child = steps[i + 2];
                        const bool identity = is(child, zkevm_opcode::identity_precompile);
                        const auto return_limit = std::size_t(step.stack_top(operands - 1));
                        if (start.gas() < step.call_access_gas || start.gas() - step.call_access_gas < child.gas()) {
                            throw std::invalid_argument("CALL trace has invalid child gas");
                        }
                        zkevm_call_frame frame {start.call_id(),
                                                step.call_id(),
                                                code_id(step.bytecode_hash()),
                                                step.pc(),
                                                start.stack_size(),
                                                (start.memory_size() + 31) / 32,
                                                return_limit == 0 ? 0 : std::size_t(step.stack_top(operands - 2)),
                                                return_limit,
                                                start.gas() - step.call_access_gas - child.gas(),
                                                child.gas(),
                                                identity ? 0 : code_id(child.bytecode_hash()),
                                                std::size_t(step.stack_top(operands - 3)),
                                                identity,
                                                active.size() + 2};
                        if (calls.static_calls) {
                            if (!is(step, calls.direct_opcode) || static_observation.child != 0)
                                throw std::invalid_argument("Expected the configured direct call in the root frame");
                            static_observation = {frame.parent_id, frame.child_id, frame.parent_code, 0,
                                                  frame.return_offset};
                        }
                        frame_rows.push_back(frame);
                        step_frames.emplace(i, frame);
                        step_frames.emplace(i + 1, frame);
                        active.push_back(frame);
                    } else if (is(step, zkevm_opcode::end_call)) {
                        if (active.empty() || step.call_id() != active.back().child_id) {
                            throw std::invalid_argument("CALL frames must close in stack order");
                        }
                        if (calls.static_calls)
                            static_observation.end_rw = step.rw_counter();
                        step_frames.emplace(i, active.back());
                        active.pop_back();
                    }
                }
                if (!active.empty()) {
                    throw std::invalid_argument("CALL trace has unclosed frames");
                }
            }

            auto call_component_context = [&](std::size_t witnesses, std::size_t rows) {
                std::vector<std::size_t> columns(witnesses);
                std::iota(columns.begin(), columns.end(), current_column);
                current_column += witnesses;
                return context_object.subcontext(columns, 0, rows);
            };
            std::size_t static_flag_column = 0;
            if (calls.static_calls) {
                static_flag_column = current_column++;
                auto table = call_component_context(StaticResult::columns,
                                                    calls.static_input_bytes + calls.static_return_bytes + 2);
                StaticResult observation(table, *input.static_result, static_observation, calls.static_input_bytes,
                                         calls.static_return_bytes, *calls.static_calls);
            }
            auto frames_context = call_component_context(CallFrames::witnesses, calls.frames + 1);
            CallFrames frames_table(frames_context, frame_rows, calls.frames);
            const auto copy_params = CallCopy::get_minimal_requirements(calls.copy_rows, root_copy_size.has_value());
            auto copy_context = call_component_context(copy_params.witnesses, copy_params.rows);
            CallCopy constrained_copies(copy_context, input.copy_events, calls.copy_rows, root_copy_size.has_value(),
                                        calls.memory_copy_enabled());
            const auto identity_params =
                IdentityCalls::get_minimal_requirements(calls.identity_calls, calls.identity_input_size);
            auto identity_context = call_component_context(identity_params.witnesses, identity_params.rows);
            IdentityCalls identities(identity_context, input.identity_calls, calls.identity_calls,
                                     calls.identity_input_size);

            if (runtime_keccak_blocks != 0) {
                const auto params = RuntimeKeccak::get_minimal_requirements(runtime_keccak_blocks);
                auto keccak_context = call_component_context(params.witnesses, params.rows);
                typename RuntimeKeccak::input_type keccak_input {input.rlc_challenge, {}};
                if constexpr (stage == GenerationStage::assignment) {
                    for (const auto &event : input.copy_events) {
                        if (event.destination_type != copy_operand_type::keccak || event.length == 0) {
                            continue;
                        }
                        if (event.source_type != copy_operand_type::memory ||
                            event.source_id > std::numeric_limits<std::size_t>::max() ||
                            event.get_bytes().size() != event.length) {
                            throw std::invalid_argument("Invalid memory event for KECCAK256");
                        }
                        keccak_input.private_input.new_buffer({event.get_bytes(), event.destination_id});
                        keccak_input.memory_sources.push_back(
                            {std::size_t(event.source_id), event.src_counter_1, event.src_counter_2});
                    }
                }
                RuntimeKeccak keccak(keccak_context, keccak_input, runtime_keccak_blocks);
            }

            CopyTable c_t = CopyTable(copy_ct, {input.copy_events, input.bytecodes}, max_copy_events);
            if (max_read_write_rows == 0) {
                auto state_context = context_object.subcontext(state_lookup_area, max_copy_events * 2, max_state);
                StateTable states(state_context, input.state_operations, max_state, state_table_mode::opcode);
            }

            BOOST_LOG_TRIVIAL(info) << "ZKEVM small field dynamic tables done";
            const bool separate_circuit_rows =
                authentication.has_value() || max_exponentiation_steps != 0 || max_read_write_rows != 0;

            if constexpr (stage == GenerationStage::assignment) {
                std::map<std::size_t, zkevm_opcode> opcodes_by_number;
                for (const auto &[opcode, impl] : opcode_impls) {
                    opcodes_by_number.emplace(opcode_to_number(opcode), opcode);
                }

                BOOST_LOG_TRIVIAL(info) << "ZKEVM assign size=" << input.zkevm_states.size() << std::endl;
                std::size_t current_row = 0;
                for (std::size_t i = 0; i < input.zkevm_states.size(); i++) {
                    const auto &current_state = input.zkevm_states[i];
                    const auto frame = step_frames.find(i);
                    const auto registered_opcode = opcodes_by_number.find(current_state.opcode());
                    if (registered_opcode == opcodes_by_number.end()) {
                        std::ostringstream error;
                        error << "Unsupported small-field zkEVM opcode 0x" << std::hex << current_state.opcode()
                              << std::dec << " at trace step " << i;
                        throw std::invalid_argument(error.str());
                    }
                    const auto current_opcode = registered_opcode->second;
                    const auto &opcode_impl = opcode_impls.at(current_opcode);
                    std::size_t current_opcode_bare_rows_amount = opcode_impl->rows_amount();
                    if (current_opcode_bare_rows_amount > max_opcode_height ||
                        current_opcode_bare_rows_amount > max_zkevm_rows - current_row) {
                        throw std::length_error("Opcode does not fit the zkEVM execution area");
                    }

                    context_type op_ct =
                        context_object.fresh_subcontext(opcode_area, current_row, current_opcode_bare_rows_amount);
                    const auto opcode_id = selector_index.at(current_opcode);

                    const bool identity_context = current_opcode == zkevm_opcode::identity_precompile ||
                                                  (current_opcode == zkevm_opcode::end_call &&
                                                   frame != step_frames.end() && frame->second.identity != 0);
                    const std::size_t bytecode_id = identity_context ? 0 : code_id(current_state.bytecode_hash());
                    BOOST_LOG_TRIVIAL(debug) << std::dec << current_opcode << " op = " << opcode_id << " assigned as "
                                             << std::hex << current_state.opcode() << std::dec << " on row "
                                             << current_row << " uses " << current_opcode_bare_rows_amount << " rows"
                                             << " call = " << current_state.call_id() << " pc = " << current_state.pc()
                                             << " sp = " << current_state.stack_size()
                                             << " mems = " << (current_state.memory_size() + 31) / 32
                                             << " rw_c = " << current_state.rw_counter()
                                             << " gas = " << current_state.gas() << " bytecode_id = " << bytecode_id;
                    //<< " bytecode_hash = 0x" << std::hex << current_state.bytecode_hash << std::dec

                    for (std::size_t j = 0; j < current_opcode_bare_rows_amount; j++) {
                        BOOST_ASSERT(current_row < max_zkevm_rows);
                        all_states[current_row] = {};
                        all_states[current_row].call_id = current_state.call_id();
                        all_states[current_row].bytecode_id = bytecode_id;
                        all_states[current_row].pc = current_state.pc();
                        all_states[current_row].opcode = opcode_to_number(current_opcode);
                        all_states[current_row].gas =
                            current_state.gas() < MAX_ZKEVM_GAS_ERROR_BOUND ?
                                current_state.gas() :
                                TYPE(0) - (std::numeric_limits<std::size_t>::max() - current_state.gas() + 1);
                        all_states[current_row].stack_size = current_state.stack_size();
                        all_states[current_row].memory_size = (current_state.memory_size() + 31) / 32;
                        ;
                        all_states[current_row].rw_counter = current_state.rw_counter();
                        std::size_t abs_gas = current_state.gas() < MAX_ZKEVM_GAS_ERROR_BOUND ?
                                                  std::size_t(all_states[current_row].gas.to_integral()) :
                                                  std::size_t((-all_states[current_row].gas).to_integral());
                        gas_chunks[current_row][0] = abs_gas / 0x10000;
                        gas_chunks[current_row][1] = abs_gas % 0x10000;

                        if (j == current_opcode_bare_rows_amount - 1)
                            opcode_selectors[current_row][opcode_id] = 1;
                        current_row++;
                    }
                    if (frame == step_frames.end()) {
                        opcode_impl->fill_context(op_ct, current_state);
                    } else {
                        auto call_state = current_state;
                        call_state.call_frame = frame->second;
                        opcode_impl->fill_context(op_ct, call_state);
                    }
                }

                const auto padding_id = selector_index.at(zkevm_opcode::padding);
                while (current_row < max_zkevm_rows) {
                    all_states[current_row] = {0, 0, 0, opcode_to_number(zkevm_opcode::padding), 0, 0, 0, 0};
                    opcode_selectors[current_row][padding_id] = 1;
                    current_row++;
                }
            }
            for (std::size_t i = 0; i < all_states.size(); i++) {
                std::size_t cur_column = 0;
                allocate(all_states[i].call_id, cur_column++, i);        // 0
                allocate(all_states[i].bytecode_id, cur_column++, i);    // 1
                allocate(all_states[i].pc, cur_column++, i);             // 2
                allocate(all_states[i].opcode, cur_column++, i);         // 3
                allocate(all_states[i].gas, cur_column++, i);            // 4
                allocate(all_states[i].stack_size, cur_column++, i);     // 5
                allocate(all_states[i].memory_size, cur_column++, i);    // 6
                allocate(all_states[i].rw_counter, cur_column++, i);     // 7
                BOOST_ASSERT(cur_column == state::get_items_amount());

                allocate(gas_chunks[i][0], cur_column++, i);    // 8
                allocate(gas_chunks[i][1], cur_column++, i);    // 9
                if (range_check_rw_counters) {
                    if constexpr (stage == GenerationStage::assignment) {
                        auto &chunks = rw_chunks[i];
                        const std::size_t current = std::size_t(all_states[i].rw_counter.to_integral());
                        if (current >= (1u << 25)) {
                            throw std::invalid_argument("Execution read/write counter exceeds 25 bits");
                        }
                        chunks[0] = current % 65536;
                        chunks[1] = current / 65536;
                        if (i + 1 < all_states.size() &&
                            all_states[i + 1].opcode != opcode_to_number(zkevm_opcode::padding)) {
                            const std::size_t next = std::size_t(all_states[i + 1].rw_counter.to_integral());
                            if (next < current) {
                                throw std::invalid_argument("Execution read/write counter moved backwards");
                            }
                            chunks[2] = (next - current) % 65536;
                            chunks[3] = (next - current) / 65536;
                        }
                    }
                    for (auto &limb : rw_chunks[i]) {
                        allocate(limb, cur_column++, i);
                    }
                }
                for (auto &selector : opcode_selectors[i]) {
                    allocate(selector, cur_column++, i);
                }
            }
            if (calls.receipt_logs) {
                auto log_context = context_object.subcontext(log_columns, 0, ReceiptLogs::rows(*calls.receipt_logs));
                ReceiptLogs logs(log_context, input.zkevm_states, all_states[2].call_id, *input.storage_change,
                                 *input.receipt_logs, *calls.receipt_logs);
                // Opcode selectors occur once, on the last row of the instruction. Together with strictly
                // increasing event RW counters, equality of the counts enforces order and completeness.
                TYPE previous {};
                for (std::size_t i = 0; i < max_zkevm_rows; ++i) {
                    TYPE emitted {};
                    for (auto op : {zkevm_opcode::LOG0, zkevm_opcode::LOG1, zkevm_opcode::LOG2, zkevm_opcode::LOG3,
                                    zkevm_opcode::LOG4})
                        emitted += opcode_selectors[i][selector_index.at(op)];
                    TYPE count {};
                    if constexpr (stage == GenerationStage::assignment)
                        count = previous + emitted;
                    allocate(count, log_count_column, i);
                    constrain(count - previous - emitted, "Count every executed LOG instruction");
                    previous = count;
                }
                constrain(previous - calls.receipt_logs->size(), "All receipt logs were executed");
            }
            if (calls.receipt_logs || calls.static_calls) {
                // Every covered instruction's writes have distinct IDs in the strict RW timeline.
                // Equal totals rule out extra writes to stack or memory anywhere in the root frame.
                auto accumulate = [&](TYPE &total, const TYPE &increment, std::size_t column, std::size_t row) {
                    TYPE next {};
                    if constexpr (stage == GenerationStage::assignment)
                        next = total + increment;
                    allocate(next, column, row);
                    constrain(next - total - increment);
                    total = next;
                };
                TYPE rw_writes {}, executed_writes {};
                for (std::size_t i = 0; i < frame_writes.size(); ++i)
                    accumulate(rw_writes, frame_writes[i], rw_write_count_column, i);
                std::vector<std::pair<std::size_t, std::size_t>> writers;
                std::vector<std::size_t> unavailable;
                for (const auto &[op, index] : selector_index) {
                    if (const auto writes = receipt_frame_write_count(op))
                        writers.emplace_back(index, writes);
                    if (calls.receipt_logs && !receipt_execution_opcode_allowed(calls.log_rules, opcode_to_number(op)))
                        unavailable.push_back(index);
                    if (calls.static_calls && static_instruction_writes_stack(op))
                        writers.emplace_back(index, 1);
                    if (calls.static_calls && op == zkevm_opcode::end_call)
                        writers.emplace_back(index, 1 + calls.static_return_bytes);
                }
                for (std::size_t i = 0; i < max_zkevm_rows; ++i) {
                    TYPE writes {};
                    for (const auto &[index, count] : writers)
                        writes += opcode_selectors[i][index] * count;
                    if (calls.memory_copy_enabled() && i + 1 < max_zkevm_rows) {
                        // Each pair of memory RW counters is one read followed later by one write.
                        // MCOPY binds delta = 3 + 2 * length, and the RW counters are range-checked.
                        const TYPE delta = all_states[i + 1].rw_counter - all_states[i].rw_counter;
                        writes += opcode_selectors[i][selector_index.at(zkevm_opcode::MCOPY)] * (delta - 3) *
                                  typename FieldType::value_type(2).inversed();
                    }
                    for (auto index : unavailable)
                        constrain(opcode_selectors[i][index], "Opcode is unavailable in Paris");
                    accumulate(executed_writes, writes, opcode_write_count_column, i);
                    if (i + 1 < max_zkevm_rows) {
                        const auto delta = all_states[i + 1].rw_counter - all_states[i].rw_counter;
                        constrain(opcode_selectors[i][selector_index.at(zkevm_opcode::MSTORE)] * (delta - 34));
                        constrain(opcode_selectors[i][selector_index.at(zkevm_opcode::MSTORE8)] * (delta - 3));
                        if (calls.static_calls)
                            constrain(opcode_selectors[i][selector_index.at(zkevm_opcode::MLOAD)] * (delta - 34));
                    }
                }
                if (calls.static_calls) {
                    // The single child initializes its arguments and writes its full return buffer once.
                    const auto row = std::max(max_zkevm_rows, max_read_write_rows);
                    auto agreement = context_object.subcontext(
                        {rw_write_count_column, opcode_write_count_column, static_flag_column}, row, 1);
                    std::array<TYPE, 3> sums {};
                    const std::array<TYPE, 3> values {rw_writes, executed_writes,
                                                      input.static_result->at(static_call_result::return_size_index)};
                    for (std::size_t j = 0; j < sums.size(); ++j) {
                        if constexpr (stage == GenerationStage::assignment)
                            sums[j] = values[j];
                        agreement.allocate(sums[j], j, 0, column_type::witness);
                        agreement.copy_constrain(sums[j], values[j]);
                    }
                    agreement.constrain(sums[0] - sums[1] - sums[2] - calls.static_input_bytes,
                                        "All frame writes have executed producers");
                } else
                    context_object.copy_constrain(rw_writes, executed_writes);
            }
            if (calls.static_calls) {
                constrain(all_states[0].call_id - 1);
                constrain(all_states[1].opcode - opcode_to_number(zkevm_opcode::start_transaction));
                constrain(all_states[2].pc);
                constrain(all_states[2].stack_size);
                constrain(all_states[2].memory_size);
                context_object.copy_constrain(all_states[2].gas,
                                              input.static_result->at(static_call_result::entry_gas_index));
                const auto static_index = selector_index.at(calls.direct_opcode);
                const auto exit_index = selector_index.at(zkevm_opcode::end_call);
                const auto selector_column = state::get_items_amount() + gas_columns + frame_rw_columns;
                lookup_table("zkevm_executed_static", {selector_column + static_index, 0, 1, 2}, 0, max_zkevm_rows);
                TYPE next_static {};
                std::vector<std::size_t> forbidden_root, forbidden_child;
                for (const auto &[op, index] : selector_index) {
                    const auto byte = opcode_to_number(op);
                    const bool child_copy_fault = calls.memory_copy_enabled() && op == zkevm_opcode::error_mcopy;
                    const bool child_memory_fault = calls.prove_memory_oog && (op == zkevm_opcode::error_mload ||
                                                                               op == zkevm_opcode::error_mstore ||
                                                                               op == zkevm_opcode::error_mstore8);
                    const bool permitted =
                        supported_static_child_opcode(byte) || child_copy_fault || child_memory_fault;
                    if (!permitted)
                        forbidden_child.push_back(index);
                    const bool boundary = op == zkevm_opcode::start_transaction ||
                                          op == zkevm_opcode::end_transaction || op == zkevm_opcode::start_block ||
                                          op == zkevm_opcode::end_block || op == zkevm_opcode::padding;
                    if (!execution_opcode_available(*calls.static_calls, byte) ||
                        (!permitted && !boundary && op != calls.direct_opcode))
                        forbidden_root.push_back(index);
                }
                for (std::size_t row = 0; row < max_zkevm_rows; ++row) {
                    TYPE flag {};
                    if constexpr (stage == GenerationStage::assignment)
                        flag = next_static;
                    allocate(flag, static_flag_column, row);
                    constrain(flag - next_static, "Static mode follows frame entry and exit");
                    constrain(flag * (flag - 1));
                    TYPE child_opcode {}, outside_profile {};
                    for (auto index : forbidden_child)
                        child_opcode += opcode_selectors[row][index];
                    for (auto index : forbidden_root)
                        outside_profile += opcode_selectors[row][index];
                    constrain(flag * child_opcode, "Static child admits only the supported pure instructions");
                    constrain(outside_profile, "Opcode outside the direct STATICCALL profile");
                    constrain((1 - flag) * (opcode_selectors[row][selector_index.at(zkevm_opcode::RETURN)] +
                                            opcode_selectors[row][selector_index.at(zkevm_opcode::REVERT)]),
                              "The root closes with STOP");
                    if (calls.memory_copy_enabled())
                        constrain((1 - flag) * opcode_selectors[row][selector_index.at(zkevm_opcode::error_mcopy)],
                                  "The root completes its direct call");
                    next_static = flag + opcode_selectors[row][static_index] - opcode_selectors[row][exit_index];
                }
                constrain(next_static, "The static frame closes");
            }
            if (constrain_state) {
                // Each storage operation exports its address and key on its final row.
                const auto selector_column = state::get_items_amount() + gas_columns + frame_rw_columns;
                auto publish = [&](zkevm_opcode opcode, const char *table) {
                    std::vector<std::size_t> cols {selector_column + selector_index.at(opcode), 0, 7};
                    for (std::size_t i = 0; i < 26; ++i)
                        cols.push_back(opcode_area[storage_provenance_column(i)]);
                    lookup_table(table, cols, 0, max_zkevm_rows);
                };
                publish(zkevm_opcode::SSTORE, "zkevm_executed_sstore");
                publish(zkevm_opcode::SLOAD, "zkevm_executed_sload");
                if (calls.prove_state_rollback)
                    publish(zkevm_opcode::error_sstore, "zkevm_executed_error_sstore");
            }
            if (prove_storage) {
                constrain(all_states[0].call_id - 1, "The block frame starts at RW 1");
                constrain(all_states[1].opcode - opcode_to_number(zkevm_opcode::start_transaction),
                          "The selected-slot statement starts its root transaction");
                if (binds_root_code(storage_mode)) {
                    auto code_context = context_object.subcontext(opcode_area, max_zkevm_rows + 6, 1);
                    SelectedStorage::bind_root_code(code_context, *input.storage_change, *input.root_code,
                                                    all_states[2].call_id, all_states[2].bytecode_id);
                }
                if (root_calldata_size) {
                    const bool with_sender =
                        storage_mode == storage_proof_mode::selected_slot_with_root_code_and_sender;
                    auto entry_context = context_object.subcontext(
                        opcode_area, max_zkevm_rows + 7, root_call_entry_rows(*root_calldata_size, with_sender));
                    root_call_entry<FieldType, stage> entry(entry_context, *input.root_entry, all_states[2].call_id,
                                                            all_states[2].gas, all_states[2].rw_counter,
                                                            *input.storage_change, with_sender);
                }
            }
            std::vector<std::array<TYPE, lastcall_write_columns>> lastcall_writes;
            if (calls.frames != 0) {
                lastcall_writes.resize(max_zkevm_rows);
                std::vector<std::size_t> columns(lastcall_write_columns);
                std::iota(columns.begin(), columns.end(), current_column);
                for (std::size_t i = 0; i < max_zkevm_rows; ++i) {
                    auto &row = lastcall_writes[i];
                    if constexpr (stage == GenerationStage::assignment) {
                        if (all_states[i].opcode == opcode_to_number(zkevm_opcode::end_call) &&
                            i + 1 < max_zkevm_rows) {
                            row = {TYPE(1), all_states[i + 1].call_id, all_states[i].rw_counter, all_states[i].call_id};
                        }
                    }
                    for (std::size_t column = 0; column < columns.size(); ++column) {
                        allocate(row[column], columns[column], i);
                    }
                }
                lookup_table("zkevm_lastcall_writes", columns, 0, max_zkevm_rows);
            }
            // 1. First opcode is START_BLOCK
            constrain(all_states[0].opcode - opcode_to_number(zkevm_opcode::start_block),
                      "First opcode is start_block");
            if constexpr (stage == GenerationStage::constraints) {
                nil::crypto3::zk::snark::expression_max_degree_visitor<
                    nil::crypto3::zk::snark::plonk_variable<typename FieldType::value_type>>
                    gates_visitor;

                // 2. Opcode range checks
                for (std::size_t i = 0; i < range_checked_opcode_columns_amount; i++) {
                    context_object.relative_lookup({context_object.relativize(opcode_area[i], -1)},
                                                   "chunk_16_bits/full", 0, max_zkevm_rows - 1);
                }
                // 3. Gas chunks range checks
                context_object.relative_lookup({context_object.relativize(gas_chunks[1][0], -1)}, "chunk_16_bits/full",
                                               0, max_zkevm_rows - 1);
                context_object.relative_lookup(
                    {context_object.relativize(((MAX_ZKEVM_GAS_BOUND >> 16) - 1) - gas_chunks[1][0], -1)},
                    "chunk_16_bits/full", 0, max_zkevm_rows - 1);
                context_object.relative_lookup({context_object.relativize(gas_chunks[1][1], -1)}, "chunk_16_bits/full",
                                               0, max_zkevm_rows - 1);

                std::vector<std::pair<TYPE, std::string>> erc;               // every row constraints
                std::vector<std::pair<TYPE, std::string>> non_padding_rc;    // 0 ... max_zkevm_rows - max_opcode_height
                std::vector<std::pair<TYPE, std::string>> nfrc;              // non-first row constraints

                // Opcode selector marks the last row of the opcode.
                // opcode_selector_sum is sum of all opcode_row_selector. It is always 1.
                TYPE last_row;
                TYPE opcode_selector_sum;
                TYPE gas_range_selector;
                TYPE current_opcode_constraint;
                TYPE evm_opcode_constraint;
                std::map<std::pair<zkevm_opcode, std::size_t>, TYPE> zkevm_opcode_row_selectors;
                std::set<zkevm_opcode> nil_opcodes = {zkevm_opcode::padding,
                                                      zkevm_opcode::error_gas,
                                                      zkevm_opcode::error_stack,
                                                      zkevm_opcode::error_returndata,
                                                      zkevm_opcode::error_codecopy,
                                                      zkevm_opcode::error_calldatacopy,
                                                      zkevm_opcode::error_mcopy,
                                                      zkevm_opcode::error_exp,
                                                      zkevm_opcode::error_mload,
                                                      zkevm_opcode::error_mstore,
                                                      zkevm_opcode::error_mstore8,
                                                      zkevm_opcode::error_sstore,
                                                      zkevm_opcode::identity_precompile,
                                                      zkevm_opcode::start_block,
                                                      zkevm_opcode::end_block,
                                                      zkevm_opcode::start_transaction,
                                                      zkevm_opcode::end_transaction,
                                                      zkevm_opcode::start_call,
                                                      zkevm_opcode::end_call};

                for (auto &[current_opcode, impl] : opcode_impls) {
                    const auto opcode_id = selector_index.at(current_opcode);
                    erc.push_back({opcode_selectors[1][opcode_id] * (1 - opcode_selectors[1][opcode_id]),
                                   "Opcode selector may be only 0 or 1"});
                    if (separate_circuit_rows) {
                        // Opcode selectors can be read by forward rotations from the execution area.
                        context_object.relative_constrain(context_object.relativize(opcode_selectors[1][opcode_id], -1),
                                                          max_zkevm_rows, max_zkevm_rows + max_opcode_height - 2,
                                                          "Opcode selectors after the execution area are zero");
                    }
                    last_row += opcode_selectors[1][opcode_id];
                    for (std::size_t j = 0; j < impl->rows_amount(); j++) {
                        opcode_selector_sum += opcode_selectors[1 + j][opcode_id];
                        current_opcode_constraint +=
                            opcode_selectors[1 + j][opcode_id] * opcode_to_number(current_opcode);
                        zkevm_opcode_row_selectors[{current_opcode, j}] = opcode_selectors[1 + j][opcode_id];
                        // STOP opcode logic is controlled by opcode
                        if (nil_opcodes.count(current_opcode) == 0 && current_opcode != zkevm_opcode::STOP) {
                            evm_opcode_constraint += opcode_selectors[1 + j][opcode_id];
                        }
                        gas_range_selector += opcode_selectors[1 + j][opcode_id];
                    }
                }
                erc.push_back({gas_range_selector * (all_states[1].gas - gas_chunks[1][0] * 0x10000 - gas_chunks[1][1]),
                               "Gas is range checked for all rows"});
                // Last_row may be only zero or 1
                erc.push_back({last_row * (last_row - 1), "last_row may be only 0 or 1"});

                // Each table row is a row for some row of some opcode
                non_padding_rc.push_back(
                    {1 - opcode_selector_sum, "One and only one of opcode_selectors in the row is 1"});
                // State opcode field is correctly encoded by opcode-row selectors

                non_padding_rc.push_back({current_opcode_constraint - all_states[1].opcode,
                                          "Opcode is constructed correctly from opcode selectors"});

                // Last max_opcode_height rows are padding
                context_object.relative_constrain(
                    context_object.relativize(current_opcode_constraint - opcode_to_number(zkevm_opcode::padding), -1),
                    max_zkevm_rows - max_opcode_height, max_zkevm_rows - 1,
                    "Last " + std::to_string(max_opcode_height) + " rows are padding");

                // Inside opcode state doesn't change
                non_padding_rc.push_back(
                    {(1 - last_row) * (all_states[1].gas - all_states[2].gas), "Inside opcode gas doesn't change"});
                non_padding_rc.push_back({(1 - last_row) * (all_states[1].stack_size - all_states[2].stack_size),
                                          "Inside opcode stack size doesn't change"});
                non_padding_rc.push_back({(1 - last_row) * (all_states[1].memory_size - all_states[2].memory_size),
                                          "Inside opcode memory size doesn't change"});
                non_padding_rc.push_back(
                    {(1 - last_row) * (all_states[1].pc - all_states[2].pc), "Inside opcode pc doesn't change"});
                non_padding_rc.push_back({(1 - last_row) * (all_states[1].rw_counter - all_states[2].rw_counter),
                                          "Inside opcode rw_counter doesn't change"});
                non_padding_rc.push_back({(1 - last_row) * (all_states[1].bytecode_id - all_states[2].bytecode_id),
                                          "Inside opcode bytecode_id doesn't change"});

                auto selector = [&](std::size_t row, zkevm_opcode opcode) -> TYPE {
                    const auto it = selector_index.find(opcode);
                    return it == selector_index.end() ? TYPE(0) : opcode_selectors[row][it->second];
                };
                const auto start_call = selector(1, zkevm_opcode::start_call);
                const auto end_call = selector(1, zkevm_opcode::end_call);
                if (calls.frames != 0) {
                    const auto &write = lastcall_writes[1];
                    erc.push_back({write[0] - end_call, "Only END_CALL updates the last child"});
                    erc.push_back({write[1] - end_call * all_states[2].call_id, "Last child update parent"});
                    erc.push_back({write[2] - end_call * all_states[1].rw_counter, "Last child update counter"});
                    erc.push_back({write[3] - end_call * all_states[1].call_id, "Last child update value"});
                }
                const auto identity = selector(1, zkevm_opcode::identity_precompile);
                if (calls.static_calls) {
                    nfrc.push_back(
                        {selector(1, zkevm_opcode::start_block), "The STATICCALL statement covers one block"});
                    nfrc.push_back(
                        {selector(1, zkevm_opcode::start_transaction) * (1 - selector(0, zkevm_opcode::start_block)),
                         "The STATICCALL statement covers one root transaction"});
                    nfrc.push_back(
                        {selector(0, zkevm_opcode::end_transaction) * (1 - selector(1, zkevm_opcode::end_block)),
                         "The block ends after the STATICCALL transaction"});
                }
                non_padding_rc.push_back(
                    {start_call * (1 - selector(0, zkevm_opcode::CALL) - selector(0, zkevm_opcode::STATICCALL)),
                     "START_CALL follows CALL"});
                non_padding_rc.push_back(
                    {identity * (1 - selector(0, zkevm_opcode::start_call)), "IDENTITY runs at child frame entry"});
                TYPE halted_child {};
                for (auto opcode :
                     {zkevm_opcode::STOP, zkevm_opcode::RETURN, zkevm_opcode::REVERT, zkevm_opcode::identity_precompile,
                      zkevm_opcode::error_gas, zkevm_opcode::error_stack, zkevm_opcode::error_returndata,
                      zkevm_opcode::error_codecopy, zkevm_opcode::error_calldatacopy, zkevm_opcode::error_mcopy,
                      zkevm_opcode::error_exp, zkevm_opcode::INVALID}) {
                    halted_child += selector(0, opcode);
                }
                if (calls.prove_memory_oog) {
                    for (auto op : {zkevm_opcode::error_mload, zkevm_opcode::error_mstore, zkevm_opcode::error_mstore8})
                        halted_child += selector(0, op);
                }
                if (calls.prove_state_rollback)
                    halted_child += selector(0, zkevm_opcode::error_sstore);
                non_padding_rc.push_back({end_call * (1 - halted_child), "END_CALL follows a child halt"});
                if (block_mode == block_context_mode::public_input || block_mode.block_hash_queries != 0) {
                    nfrc.push_back({selector(1, zkevm_opcode::start_block), "The statement covers one block"});
                }
                if (prove_storage) {
                    nfrc.push_back({selector(1, zkevm_opcode::start_block), "The statement covers one block"});
                    nfrc.push_back(
                        {selector(1, zkevm_opcode::start_transaction) * (1 - selector(0, zkevm_opcode::start_block)),
                         "The statement covers one root transaction"});
                    TYPE disallowed {};
                    for (auto op : {zkevm_opcode::CALL, zkevm_opcode::start_call, zkevm_opcode::end_call,
                                    zkevm_opcode::identity_precompile, zkevm_opcode::REVERT, zkevm_opcode::INVALID,
                                    zkevm_opcode::error_stack, zkevm_opcode::error_gas, zkevm_opcode::error_returndata,
                                    zkevm_opcode::error_codecopy, zkevm_opcode::error_calldatacopy,
                                    zkevm_opcode::error_mcopy, zkevm_opcode::error_exp})
                        disallowed += selector(1, op);
                    if (calls.prove_memory_oog) {
                        for (auto op :
                             {zkevm_opcode::error_mload, zkevm_opcode::error_mstore, zkevm_opcode::error_mstore8})
                            disallowed += selector(1, op);
                    }
                    if (calls.prove_state_rollback)
                        disallowed += selector(1, zkevm_opcode::error_sstore);
                    erc.push_back({disallowed, "Selected storage requires a successful root execution"});
                    nfrc.push_back(
                        {selector(0, zkevm_opcode::end_transaction) * (1 - selector(1, zkevm_opcode::end_block)),
                         "The block closes after the root transaction"});
                    nfrc.push_back({selector(0, zkevm_opcode::end_block) * (1 - selector(1, zkevm_opcode::padding)),
                                    "Execution ends after the block"});
                }
                const auto previous_start_block = selector(0, zkevm_opcode::start_block);
                const auto previous_end_tx = selector(0, zkevm_opcode::end_transaction);
                non_padding_rc.push_back(
                    {selector(1, zkevm_opcode::start_transaction) * (1 - previous_start_block - previous_end_tx),
                     "Transaction starts at a block or transaction boundary"});
                non_padding_rc.push_back(
                    {selector(1, zkevm_opcode::end_block) * (1 - previous_start_block - previous_end_tx),
                     "Block ends at a transaction boundary"});
                const auto root_halt = halted_child - selector(0, zkevm_opcode::identity_precompile);
                non_padding_rc.push_back(
                    {selector(1, zkevm_opcode::end_transaction) * (1 - root_halt), "Transaction ends at a root halt"});
                nfrc.push_back({selector(1, zkevm_opcode::start_block) * (1 - selector(0, zkevm_opcode::end_block)),
                                "A new block follows the prior block end"});
                nfrc.push_back({selector(1, zkevm_opcode::padding) *
                                    (1 - selector(0, zkevm_opcode::end_block) - selector(0, zkevm_opcode::padding)),
                                "Execution stops at a block boundary"});
                const auto frame_change =
                    selector(1, zkevm_opcode::CALL) + selector(1, zkevm_opcode::STATICCALL) + end_call +
                    selector(1, zkevm_opcode::start_block) + selector(1, zkevm_opcode::start_transaction) +
                    selector(1, zkevm_opcode::end_transaction) + selector(1, zkevm_opcode::end_block);
                const auto next_live = 1 - selector(2, zkevm_opcode::padding);
                if (range_check_rw_counters) {
                    for (std::size_t i = 0; i < frame_rw_columns; ++i) {
                        const TYPE limb = rw_chunks[1][i];
                        context_object.relative_lookup({context_object.relativize(limb, -1)}, "chunk_16_bits/full", 0,
                                                       max_zkevm_rows - 1);
                        if (i % 2 == 1) {
                            context_object.relative_lookup({context_object.relativize(rw_high_bound - limb, -1)},
                                                           "chunk_16_bits/full", 0, max_zkevm_rows - 1);
                        }
                    }
                    erc.push_back({all_states[1].rw_counter - rw_chunks[1][0] - 65536 * rw_chunks[1][1],
                                   "Execution read/write counters are bounded"});
                    non_padding_rc.push_back({next_live * (all_states[2].rw_counter - all_states[1].rw_counter -
                                                           rw_chunks[1][2] - 65536 * rw_chunks[1][3]),
                                              "Execution read/write counters cannot move backwards"});
                }
                non_padding_rc.push_back(
                    {(1 - frame_change) * next_live * (all_states[2].call_id - all_states[1].call_id),
                     "The call ID only changes at frame boundaries"});
                non_padding_rc.push_back({(1 - frame_change - start_call) * next_live *
                                              (all_states[2].bytecode_id - all_states[1].bytecode_id),
                                          "The bytecode ID only changes at frame boundaries"});

                std::map<std::pair<zkevm_opcode, std::size_t>, std::vector<TYPE>> opcode_constraints_aggregator;
                std::map<std::tuple<zkevm_opcode, std::size_t, std::string>, std::vector<std::vector<TYPE>>>
                    opcode_lookup_constraints_aggregator;

                std::size_t max_opcode_row_constraints = 0;
                for (const auto &[current_opcode, impl] : opcode_impls) {
                    const auto current_opcode_bare_rows_amount = impl->rows_amount();
                    context_type fresh_ct =
                        context_object.fresh_subcontext(opcode_area, 1, 1 + current_opcode_bare_rows_amount);
                    zkevm_state_vars<FieldType> opcode_state_vars(all_states, current_opcode_bare_rows_amount);

                    impl->fill_context(fresh_ct, opcode_state_vars);
                    auto opcode_constraints = fresh_ct.get_constraints();

                    // std::cout << "Current opcode " << opcode_to_string(current_opcode) << std::endl;
                    for (const auto &constr_list : opcode_constraints) {
                        for (const auto &local_row : constr_list.first) {
                            for (auto [constraint, name] : constr_list.second) {
                                auto degree = gates_visitor.compute_max_degree(constraint);
                                if (degree > 3) {
                                    throw std::invalid_argument("Opcode " + opcode_to_string(current_opcode) +
                                                                " exceeds local gate degree 3 on row " +
                                                                std::to_string(local_row));
                                }
                                size_t real_row = 0;
                                auto C = constraint;
                                if (local_row > current_opcode_bare_rows_amount) {
                                    // For constraints on the next opcode state-only
                                    BOOST_ASSERT(local_row == current_opcode_bare_rows_amount + 1);
                                    C = C.rotate(1).value();
                                } else {
                                    real_row = current_opcode_bare_rows_amount - local_row;
                                }
                                auto &row_constraints = opcode_constraints_aggregator[{current_opcode, real_row}];
                                row_constraints.push_back(C);
                                if (row_constraints.size() > max_opcode_row_constraints) {
                                    max_opcode_row_constraints = row_constraints.size();
                                }
                                // std::cout << "\t" << local_row << "=>" << real_row << ": " << C << std::endl;
                            }
                            // std::cout << std::endl;
                        }
                    }

                    auto opcode_lookup_constraints = fresh_ct.get_lookup_constraints();
                    for (const auto &constr_list : opcode_lookup_constraints) {
                        for (const auto &local_row : constr_list.first) {
                            for (auto lookup_constraint : constr_list.second) {
                                for (auto constraint : lookup_constraint.second) {
                                    // std::cout << "\t\t" << constraint << std::endl;
                                    auto degree = gates_visitor.compute_max_degree(constraint);
                                    if (degree > 2) {
                                        throw std::invalid_argument("Opcode " + opcode_to_string(current_opcode) +
                                                                    " exceeds lookup input degree 2 on row " +
                                                                    std::to_string(local_row));
                                    }
                                }
                                std::size_t real_row = current_opcode_bare_rows_amount - local_row;
                                opcode_lookup_constraints_aggregator[{current_opcode, real_row,
                                                                      lookup_constraint.first}]
                                    .push_back(lookup_constraint.second);
                                // std::cout << "\t" << local_row << "=>" << real_row  << ": " <<
                                // lookup_constraint.first << std::endl; std::cout << std::endl;
                            }
                        }
                    }
                }

                BOOST_LOG_TRIVIAL(info) << "Accumulate constraints " << max_opcode_row_constraints << std::endl;
                for (std::size_t i = 0; i < max_opcode_row_constraints; i++) {
                    // std::cout << "\tConstraint " << i << std::endl;
                    TYPE acc_constraint;
                    std::string acc_name;
                    bool has_something = false;
                    for (auto &[pair, constraints] : opcode_constraints_aggregator) {
                        if (constraints.size() <= i)
                            continue;
                        has_something = true;
                        acc_constraint +=
                            context_object.relativize(zkevm_opcode_row_selectors.at(pair), -1) * constraints[i];
                        auto name = opcode_to_string(pair.first) + ":" + std::to_string(i) + ";";
                        acc_name += name;
                        // std::cout << "\topcode " << pair.first << " row " << pair.second << " constraint " <<
                        // context_object.relativize(zkevm_opcode_row_selectors[pair], -1) * constraints[i] <<
                        // std::endl;
                        ;
                        // context_object.constrain_all_rows(context_object.relativize(zkevm_opcode_row_selectors.at(pair),
                        // -1) * constraints[i], name);
                    }
                    if (has_something) {
                        if (separate_circuit_rows) {
                            context_object.relative_constrain(acc_constraint, 0, max_zkevm_rows - 1, acc_name);
                        } else {
                            context_object.constrain_all_rows(acc_constraint, acc_name, true);    // Large rotation
                        }
                    }
                    // std::cout << "\t" << acc_constraint << std::endl;
                }

                std::map<std::string, std::vector<std::vector<TYPE>>> acc_lookup_constraints;
                for (auto &[key, exprs] : opcode_lookup_constraints_aggregator) {
                    auto &[local_opcode, local_row, table_name] = key;
                    // std::cout << "\t" << local_opcode << ", " << local_row << ", " << table_name << std::endl;
                    if (acc_lookup_constraints.find(table_name) == acc_lookup_constraints.end())
                        acc_lookup_constraints[table_name] = {};
                    if (acc_lookup_constraints[table_name].size() < exprs.size())
                        acc_lookup_constraints[table_name].resize(exprs.size());
                    for (std::size_t i = 0; i < exprs.size(); i++) {
                        acc_lookup_constraints[table_name][i].resize(exprs[i].size());
                        for (std::size_t j = 0; j < exprs[i].size(); j++) {
                            // std::cout << "\t\t" << exprs[i][j] << std::endl;
                            acc_lookup_constraints[table_name][i][j] +=
                                context_object.relativize(zkevm_opcode_row_selectors[{local_opcode, local_row}], -1) *
                                exprs[i][j];
                        }
                    }
                }
                for (auto &[table_name, constraint_list] : acc_lookup_constraints) {
                    for (auto &exprs : constraint_list) {
                        if (separate_circuit_rows) {
                            context_object.relative_lookup(exprs, table_name, 0, max_zkevm_rows - 1);
                        } else {
                            context_object.lookup_all_rows(exprs, table_name);
                        }
                    }
                }

                for (auto &constr : erc) {
                    context_object.relative_constrain(context_object.relativize(constr.first, -1), 0,
                                                      max_zkevm_rows - 1, constr.second);
                }
                for (auto &constr : non_padding_rc) {
                    context_object.relative_constrain(context_object.relativize(constr.first, -1), 0,
                                                      max_zkevm_rows - max_opcode_height - 1, constr.second);
                }
                for (auto &constr : nfrc) {
                    context_object.relative_constrain(context_object.relativize(constr.first, -1), 1,
                                                      max_zkevm_rows - 1, constr.second);
                }

                std::vector<TYPE> tmp(5);
                tmp[0] = context_object.relativize(evm_opcode_constraint * 2, -1);
                tmp[1] = context_object.relativize(evm_opcode_constraint * all_states[1].pc, -1);
                tmp[2] = context_object.relativize(evm_opcode_constraint * all_states[1].opcode, -1);
                tmp[3] = context_object.relativize(evm_opcode_constraint, -1);
                tmp[4] = context_object.relativize(evm_opcode_constraint * all_states[1].bytecode_id, -1);

                context_object.relative_lookup(tmp, "zkevm_bytecode", 1, max_zkevm_rows - 1);
            }
        }

    protected:
        static constexpr std::size_t max_opcode_height = 14;    // must be even
        static constexpr std::size_t opcode_columns_amount = opcode_workspace::columns;
        static constexpr std::size_t range_checked_opcode_columns_amount = opcode_workspace::u16_columns;
    };

    template<typename FieldType, GenerationStage stage>
    class zkevm_with_authenticated_bytecode : public zkevm<FieldType, stage> {
        using base = zkevm<FieldType, stage>;
        using context_type = context<FieldType, stage>;
        using typename base::bytecode_authentication_limits;

    public:
        using typename base::input_type;
        using typename base::table_params;

        static table_params get_minimal_requirements(
            std::size_t max_zkevm_rows, std::size_t max_copy_events, std::size_t instances_rw_8,
            std::size_t instances_rw_256, std::size_t max_exponentations, std::size_t max_bytecode,
            std::size_t max_state, std::size_t max_keccak_blocks, std::size_t max_bytecodes_amount,
            std::size_t max_exponentiation_steps = 0, std::size_t max_read_write_rows = 0, call_frame_limits calls = {},
            std::size_t runtime_keccak_blocks = 0, execution_block_options block_mode = block_context_mode::disabled,
            storage_proof_mode storage_mode = storage_proof_mode::disabled,
            std::optional<std::size_t> root_calldata_size = std::nullopt) {
            return base::get_requirements(max_zkevm_rows, max_copy_events, instances_rw_8, instances_rw_256,
                                          max_exponentations, max_bytecode, max_state,
                                          bytecode_authentication_limits {max_keccak_blocks, max_bytecodes_amount},
                                          max_exponentiation_steps, max_read_write_rows, calls, runtime_keccak_blocks,
                                          block_mode, storage_mode, root_calldata_size);
        }

        static void allocate_public_inputs(context_type &context, input_type &input, std::size_t max_zkevm_rows,
                                           std::size_t max_copy_events, std::size_t instances_rw_8,
                                           std::size_t instances_rw_256, std::size_t max_exponentations,
                                           std::size_t max_bytecode, std::size_t max_state, std::size_t, std::size_t,
                                           std::size_t = 0, std::size_t = 0, call_frame_limits calls = {},
                                           std::size_t = 0,
                                           execution_block_options block_mode = block_context_mode::disabled,
                                           storage_proof_mode storage_mode = storage_proof_mode::disabled,
                                           std::optional<std::size_t> root_calldata_size = std::nullopt) {
            base::allocate_public_inputs(context, input, max_zkevm_rows, max_copy_events, instances_rw_8,
                                         instances_rw_256, max_exponentations, max_bytecode, max_state, 0, 0, calls, 0,
                                         block_mode, storage_mode, root_calldata_size);
        }

        zkevm_with_authenticated_bytecode(context_type &context, const input_type &input, std::size_t max_zkevm_rows,
                                          std::size_t max_copy_events, std::size_t instances_rw_8,
                                          std::size_t instances_rw_256, std::size_t max_exponentations,
                                          std::size_t max_bytecode, std::size_t max_state,
                                          std::size_t max_keccak_blocks, std::size_t max_bytecodes_amount,
                                          std::size_t max_exponentiation_steps = 0, std::size_t max_read_write_rows = 0,
                                          call_frame_limits calls = {}, std::size_t runtime_keccak_blocks = 0,
                                          execution_block_options block_mode = block_context_mode::disabled,
                                          storage_proof_mode storage_mode = storage_proof_mode::disabled,
                                          std::optional<std::size_t> root_calldata_size = std::nullopt) :
            base(context, input, max_zkevm_rows, max_copy_events, instances_rw_8, instances_rw_256, max_exponentations,
                 max_bytecode, max_state, max_exponentiation_steps, max_read_write_rows, calls, runtime_keccak_blocks,
                 block_mode, storage_mode, bytecode_authentication_limits {max_keccak_blocks, max_bytecodes_amount},
                 root_calldata_size) {
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_small_field
