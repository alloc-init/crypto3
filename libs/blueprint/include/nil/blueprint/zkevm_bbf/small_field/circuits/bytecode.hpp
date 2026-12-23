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

#include <stdexcept>

#include <nil/blueprint/zkevm_bbf/types/opcode_enum.hpp>
#include <nil/blueprint/zkevm_bbf/types/hashed_buffers.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/bytecode.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/bytecode_hash.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/keccak.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename FieldType, GenerationStage stage>
    class bytecode : public generic_component<FieldType, stage> {
        using typename generic_component<FieldType, stage>::context_type;
        using generic_component<FieldType, stage>::allocate;
        using generic_component<FieldType, stage>::copy_constrain;
        using generic_component<FieldType, stage>::constrain;
        using generic_component<FieldType, stage>::lookup;
        using generic_component<FieldType, stage>::lookup_table;

        using BytecodeTable = bytecode_table<FieldType, stage>;
        using KeccakTable = keccak_table<FieldType, stage>;
        using BytecodeHashTable = bytecode_hash_table<FieldType, stage>;

    public:
        using typename generic_component<FieldType, stage>::table_params;
        using typename generic_component<FieldType, stage>::TYPE;

        struct input_type {
            TYPE rlc_challenge;

            BytecodeTable::input_type bytecodes;
            KeccakTable::private_input_type keccak_buffers;
        };

        enum class hash_source { witness_table, constrained_keccak };

        std::size_t max_bytecode_size;
        std::size_t max_keccak_blocks;
        std::size_t max_bytecodes_amount;

        static table_params get_minimal_requirements(std::size_t max_bytecode_size,
                                                     std::size_t max_keccak_blocks,
                                                     std::size_t max_bytecodes_amount) {
            auto params = get_constrained_keccak_requirements(max_bytecode_size, max_bytecodes_amount);
            if (max_keccak_blocks > max_bytecode_size - max_bytecodes_amount) {
                throw std::invalid_argument("Invalid bytecode Keccak table capacity");
            }
            // Inactive summary lookups always need the empty-message RLC and digest.
            params.rows = std::max(params.rows, max_bytecodes_amount + KeccakTable::get_rows(max_keccak_blocks));
            return params;
        }

        static table_params get_constrained_keccak_requirements(std::size_t max_bytecode_size,
                                                                std::size_t max_bytecodes_amount) {
            if (max_bytecode_size < 3 || max_bytecodes_amount < 2 || max_bytecodes_amount > max_bytecode_size ||
                max_bytecode_size >= FieldType::modulus) {
                throw std::invalid_argument("Invalid bytecode table capacity");
            }
            return {.witnesses = BytecodeTable::get_witness_amount() +
                                 std::max(KeccakTable::get_witness_amount(), BytecodeHashTable::get_witness_amount()) +
                                 9,
                    .public_inputs = 1,
                    .constants = 10,
                    .rows = max_bytecode_size};
        }

        static void allocate_public_inputs(context_type &context, input_type &input, std::size_t max_bytecode_size,
                                           std::size_t max_keccak_blocks, std::size_t max_bytecodes_amount) {
            context.allocate(input.rlc_challenge, 0, 0, column_type::public_input);
        }

        bytecode(context_type &context_object,
                 input_type input,
                 std::size_t max_bytecode_size_,
                 std::size_t max_keccak_blocks_,
                 std::size_t max_bytecodes_amount_,
                 hash_source source = hash_source::witness_table) :
            max_bytecode_size(max_bytecode_size_), max_keccak_blocks(max_keccak_blocks_),
            max_bytecodes_amount(max_bytecodes_amount_), generic_component<FieldType, stage>(context_object) {
            BOOST_LOG_TRIVIAL(trace) << "Small field bytecode circuit assignment" << std::endl;

            const bool exact_hashes = source == hash_source::constrained_keccak;
            if (exact_hashes) {
                get_constrained_keccak_requirements(max_bytecode_size, max_bytecodes_amount);
            } else {
                get_minimal_requirements(max_bytecode_size, max_keccak_blocks, max_bytecodes_amount);
            }
            if constexpr (stage == GenerationStage::assignment) {
                const auto &bytecodes = input.bytecodes.get_data();
                if (bytecodes.size() >= max_bytecodes_amount) {
                    throw std::invalid_argument("Bytecodes exceed the hash summary capacity");
                }
            }

            std::size_t current_column = 0;
            std::vector<std::size_t> bytecode_lookup_area;
            for (std::size_t i = 0; i < BytecodeTable::get_witness_amount(); i++) {
                bytecode_lookup_area.push_back(current_column++);
            }
            context_type bytecode_ct = context_object.subcontext(bytecode_lookup_area, 0, max_bytecode_size);
            BytecodeTable bc_t(bytecode_ct, input.bytecodes, max_bytecode_size, true);

            std::size_t bytecode_hash_column = current_column;
            std::vector<std::size_t> bytecode_hash_lookup_area;
            for (std::size_t i = 0; i < BytecodeHashTable::get_witness_amount(); i++) {
                bytecode_hash_lookup_area.push_back(bytecode_hash_column++);
            }
            context_type bytecode_hash_ct =
                context_object.subcontext(bytecode_hash_lookup_area, 0, max_bytecodes_amount);
            BytecodeHashTable bytecode_hash_t(bytecode_hash_ct, input.bytecodes, max_bytecodes_amount);

            if (!exact_hashes) {
                std::size_t keccak_column = current_column;
                std::vector<std::size_t> keccak_lookup_area;
                for (std::size_t i = 0; i < KeccakTable::get_witness_amount(); i++) {
                    keccak_lookup_area.push_back(keccak_column++);
                }
                context_type keccak_ct = context_object.subcontext(keccak_lookup_area, max_bytecodes_amount,
                                                                   KeccakTable::get_rows(max_keccak_blocks));
                KeccakTable keccak_t(keccak_ct, {input.rlc_challenge, input.keccak_buffers}, max_keccak_blocks);
            }

            const std::vector<TYPE> &tag = bc_t.tag;
            const std::vector<TYPE> &index = bc_t.index;
            const std::vector<TYPE> &value = bc_t.value;
            const std::vector<TYPE> &is_opcode = bc_t.is_opcode;
            const std::vector<TYPE> &bytecode_id = bc_t.bytecode_id;
            std::vector<TYPE> rlc_challenge(max_bytecode_size);
            std::vector<TYPE> push_size(max_bytecode_size);
            std::vector<TYPE> length_left(max_bytecode_size);
            std::vector<TYPE> value_rlc(max_bytecode_size);
            std::vector<TYPE> is_header(max_bytecode_size);
            std::vector<TYPE> is_byte(max_bytecode_size);
            std::vector<TYPE> hash_value_rlc(max_bytecodes_amount);
            std::vector<TYPE> is_last_row(max_bytecode_size);
            std::vector<TYPE> completed_length(max_bytecode_size);

            if constexpr (stage == GenerationStage::assignment) {
                const auto &bytecodes = input.bytecodes.get_data();
                std::size_t cur = 0;
                rlc_challenge[0] = input.rlc_challenge;

                for (std::size_t i = 0; i < bytecodes.size(); i++) {
                    const auto &buffer = bytecodes[i].first;
                    // Header
                    length_left[cur] = buffer.size();
                    value_rlc[cur] = buffer.size();
                    is_header[cur] = 1;
                    rlc_challenge[cur] = input.rlc_challenge;
                    cur++;

                    // Bytes
                    std::size_t push_size_value = 0;
                    for (std::size_t j = 0; j < buffer.size(); j++, cur++) {
                        length_left[cur] = length_left[cur - 1] - 1;
                        is_byte[cur] = 1;
                        auto byte = buffer[j];
                        if (push_size_value == 0) {
                            push_size_value = legacy_push_data_size(byte);
                        } else {
                            push_size_value--;
                        }
                        push_size[cur] = push_size_value;
                        rlc_challenge[cur] = input.rlc_challenge;
                        value_rlc[cur] = value_rlc[cur - 1] * input.rlc_challenge + byte;
                        BOOST_LOG_TRIVIAL(trace)
                            << cur << ". " << index[cur] << (is_opcode[cur] == 1 ? " Opcode byte 0x" : " PUSH data 0x")
                            << std::hex << std::size_t(byte) << std::dec;
                    }
                    is_last_row[cur - 1] = 1;
                    hash_value_rlc[i] = value_rlc[cur - 1];
                }
            }

            std::size_t is_last_row_index = 0;
            std::size_t bytecode_id_index = bytecode_lookup_area[4];
            std::size_t value_rlc_index = 0;
            std::size_t last_column = 0;
            for (std::size_t i = 0; i < max_bytecode_size; i++) {
                current_column = BytecodeTable::get_witness_amount() +
                                 std::max(KeccakTable::get_witness_amount(), BytecodeHashTable::get_witness_amount());
                allocate(length_left[i], current_column++, i);
                value_rlc_index = current_column;
                allocate(value_rlc[i], current_column++, i);
                allocate(push_size[i], current_column++, i);
                allocate(rlc_challenge[i], current_column++, i);
                allocate(is_header[i], current_column++, i);
                allocate(is_byte[i], current_column++, i);
                is_last_row_index = current_column;
                allocate(is_last_row[i], current_column++, i);
                last_column = current_column;
                completed_length[i] = index[i] + is_byte[i];
                allocate(completed_length[i], last_column + 1, i);
            }
            for (std::size_t i = 0; i < max_bytecodes_amount; i++) {
                allocate(hash_value_rlc[i], last_column, i);
            }

            copy_constrain(input.rlc_challenge, rlc_challenge[0]);
            constrain(bytecode_id[0] - is_header[0]);
            constrain(is_byte[0]);
            if constexpr (stage == GenerationStage::constraints) {
                std::vector<TYPE> every_row_constraints;
                std::vector<TYPE> non_first_row_constraints;

                // 0. Dynamic selectors may be only 0 or 1
                every_row_constraints.push_back(is_header[1] * (is_header[1] - 1));
                every_row_constraints.push_back(is_byte[1] * (is_byte[1] - 1));
                // 1. Only one of them may be 1 on a row
                TYPE is_filled = is_header[1] + is_byte[1];
                TYPE is_padding = 1 - is_filled;
                every_row_constraints.push_back(is_filled * (is_filled - 1));
                // Row tags distinguish padding, headers and bytes.
                every_row_constraints.push_back(tag[1] - is_header[1] - is_byte[1] * 2);
                // 3. For HEADER index is 0
                every_row_constraints.push_back(is_header[1] * index[1]);
                // 4. In contract header length_left == contract length
                every_row_constraints.push_back(is_header[1] * (length_left[1] - value[1]));
                // 5. is_opcode is zeroes or ones
                every_row_constraints.push_back(is_opcode[1] * (is_opcode[1] - 1));
                // The PUSH countdown starts at zero outside the byte stream.
                every_row_constraints.push_back((1 - is_byte[1]) * is_opcode[1]);
                every_row_constraints.push_back((1 - is_byte[1]) * push_size[1]);
                // 7. value_rlc for HEADERS == length_left
                every_row_constraints.push_back(is_header[1] * (value_rlc[1] - length_left[1]));

                // 8. INDEX for first contract byte is zero
                non_first_row_constraints.push_back(is_header[0] * index[1]);
                // 9. INDEX is incremented for all bytes
                non_first_row_constraints.push_back((1 - is_header[0]) * is_byte[1] * (index[1] - index[0] - 1));
                // A contract ends once its remaining length reaches zero.
                every_row_constraints.push_back(is_last_row[1] * length_left[1]);
                // 11. First is_opcode on BYTE after HEADER is 1
                non_first_row_constraints.push_back(is_header[0] * is_byte[1] * (is_opcode[1] - 1));
                // A PUSH immediate consumes one byte of the countdown.
                non_first_row_constraints.push_back(is_byte[1] * (1 - is_opcode[1]) *
                                                    (push_size[0] - push_size[1] - 1));
                // 13. before opcode push_size is always zero
                non_first_row_constraints.push_back(is_opcode[1] * push_size[0]);
                // 14. for all bytes bytecode_id is similar to previous
                non_first_row_constraints.push_back(is_byte[1] * (bytecode_id[0] - bytecode_id[1]));
                // 15. for all bytes RLC is correct
                non_first_row_constraints.push_back(is_byte[1] *
                                                    (value_rlc[1] - value_rlc[0] * rlc_challenge[1] - value[1]));
                // 16. for each BYTEs rlc_challenge are similar
                non_first_row_constraints.push_back(is_filled * (rlc_challenge[1] - rlc_challenge[0]));
                // An empty bytecode ends at its header.
                non_first_row_constraints.push_back(is_last_row[0] - (1 - is_byte[1]) * (is_byte[0] + is_header[0]));
                // 18. bytecode_id increased for each bytecode
                non_first_row_constraints.push_back(is_header[1] * (bytecode_id[1] - bytecode_id[0] - 1));
                // Remaining length decreases on each byte, followed by terminal padding.
                non_first_row_constraints.push_back((length_left[0] - length_left[1] - 1) * is_byte[1]);
                constrain(is_header[max_bytecode_size - 1] + is_byte[max_bytecode_size - 1]);

                context_object.relative_constrain(
                    context_object.relativize(is_padding * (is_header[2] + is_byte[2]), -1), 0, max_bytecode_size - 2);
                const std::size_t padding_row = max_bytecode_size - 1;
                constrain(index[padding_row]);
                constrain(value[padding_row]);
                constrain(bytecode_id[padding_row]);
                constrain(is_last_row[padding_row]);
                constrain(value_rlc[padding_row]);

                // Lookup_table
                BOOST_LOG_TRIVIAL(trace) << "zkevm_bytecode_data_with_rlc " << is_last_row_index << " "
                                         << bytecode_id_index << " " << last_column + 1 << " " << value_rlc_index;
                context_object.lookup_table("zkevm_bytecode_data_with_rlc",
                                            {
                                                is_last_row_index,
                                                bytecode_id_index,
                                                last_column + 1,
                                                value_rlc_index,
                                            },
                                            0, max_bytecode_size);

                for (auto &constraint : every_row_constraints) {
                    context_object.relative_constrain(context_object.relativize(constraint, -1), 0,
                                                      max_bytecode_size - 1);
                }
                for (auto &constraint : non_first_row_constraints) {
                    context_object.relative_constrain(context_object.relativize(constraint, -1), 1,
                                                      max_bytecode_size - 1);
                }
                // Lookups
                const auto lookup_end = max_bytecode_size - 1;
                std::vector<TYPE> tmp = {is_byte[1] * value[1]};
                context_object.relative_lookup(context_object.relativize(tmp, -1), "byte_range_table/full", 0,
                                               lookup_end);
                tmp = {is_byte[1] * push_size[1]};
                context_object.relative_lookup(context_object.relativize(tmp, -1), "byte_range_table/full", 0,
                                               lookup_end);

                tmp = {value[1] * is_opcode[1], push_size[1] * is_opcode[1], is_opcode[1]};
                context_object.relative_lookup(context_object.relativize(tmp, -1), "zkevm_opcodes/bytecode", 0,
                                               lookup_end);

                tmp = {
                    is_last_row[1],
                    is_last_row[1] * bytecode_id[1],
                    is_last_row[1] * completed_length[1],
                };
                context_object.relative_lookup(context_object.relativize(tmp, -1), "zkevm_bytecode_hash", 0,
                                               lookup_end);

                tmp = {
                    bytecode_hash_t.tag[1],
                    bytecode_hash_t.tag[1] * bytecode_hash_t.bytecode_id[1],
                    bytecode_hash_t.tag[1] * bytecode_hash_t.bytecode_size[1],
                    bytecode_hash_t.tag[1] * hash_value_rlc[1],
                };
                context_object.relative_lookup(context_object.relativize(tmp, -1), "zkevm_bytecode_data_with_rlc", 0,
                                               max_bytecodes_amount - 1);

                if (exact_hashes) {
                    tmp = {bytecode_hash_t.tag[1], bytecode_hash_t.bytecode_id[1], bytecode_hash_t.bytecode_size[1]};
                } else {
                    tmp = {hash_value_rlc[1]};
                }
                for (std::size_t i = 0; i < 16; i++) {
                    tmp.push_back(bytecode_hash_t.bytecode_hash[1][i]);
                }
                context_object.relative_lookup(context_object.relativize(tmp, -1),
                                               exact_hashes ? "keccak_bytecode_hashes" : "keccak_table", 0,
                                               max_bytecodes_amount - 1);
            }
        };
    };
}    // namespace nil::blueprint::bbf::zkevm_small_field
