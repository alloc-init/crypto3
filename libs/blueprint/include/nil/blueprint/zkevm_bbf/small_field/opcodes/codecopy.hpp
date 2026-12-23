//---------------------------------------------------------------------------//
// Copyright (c) 2025 Antoine Cyr <antoinecyr@nil.foundation>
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

#include <nil/blueprint/zkevm_bbf/opcodes/memory_access.hpp>

#include <array>
#include <numeric>
#include <vector>

#include <nil/blueprint/zkevm_bbf/small_field/opcodes/error_gas.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/memory_expansion.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/copy.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/call_frame.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename FieldType, GenerationStage stage, bool out_of_gas = false,
             copy_operand_type source_type = copy_operand_type::bytecode,
             zkevm_opcode memory_fault = zkevm_opcode::padding>
    class zkevm_codecopy_bbf : generic_component<FieldType, stage> {
        using base = generic_component<FieldType, stage>;
        using base::allocate;
        using base::constrain;
        using base::lookup;
        using typename base::context_type;
        using typename base::TYPE;
        using word = std::array<TYPE, 16>;
        using comparison = max_30<FieldType, stage>;
        using rw = rw_256_table<FieldType, stage>;
        static constexpr bool fixed_width = memory_fault != zkevm_opcode::padding;
        static_assert(!fixed_width || (out_of_gas && (memory_fault == zkevm_opcode::error_mload ||
                                                      memory_fault == zkevm_opcode::error_mstore ||
                                                      memory_fault == zkevm_opcode::error_mstore8)));
        static constexpr std::size_t radix = 65536;
        static_assert(source_type == copy_operand_type::bytecode || source_type == copy_operand_type::calldata);
        static_assert(codecopy_cost_limit == (1u << 24));
        static_assert(FieldType::modulus > (1u << 30) + MAX_ZKEVM_GAS_BOUND);

        TYPE nonzero(const TYPE &value, std::size_t col, std::size_t row) {
            TYPE inverse {};
            if constexpr (stage == GenerationStage::assignment) {
                if (!value.is_zero())
                    inverse = value.inversed();
            }
            allocate(inverse, col, row);
            TYPE flag = value * inverse;
            allocate(flag, col + 1, row);
            constrain(value * (1 - flag));
            return flag;
        }

        // All 16 limbs have already been range checked. Split the 24th bit
        // boundary and detect any set bit above it before entering the field.
        struct bounded_operand {
            TYPE value;
            TYPE saturated;
            TYPE middle_byte;
        };
        bounded_operand cap_operand(const word &input, std::size_t row) {
            TYPE middle {}, high {};
            if constexpr (stage == GenerationStage::assignment) {
                middle = input[14].to_integral() % 256;
                high = input[14].to_integral() / 256;
            }
            allocate(middle, 16, row);
            allocate(high, 17, row);
            lookup(middle, "byte_range_table/full");
            lookup(high, "byte_range_table/full");
            constrain(input[14] - middle - 256 * high);
            TYPE upper = std::accumulate(input.begin(), input.begin() + 14, high);
            TYPE saturated = nonzero(upper, 18, row);
            TYPE value = saturated * codecopy_cost_limit + (1 - saturated) * (middle * radix + input[15]);
            allocate(value, 20, row);
            return {value, saturated, middle};
        }

        struct limits {
            TYPE min;
            TYPE max;
        };

        limits compare(context_type &context, std::size_t column, std::size_t row, const TYPE &a, const TYPE &b) {
            std::vector<std::size_t> columns(6);
            std::iota(columns.begin(), columns.end(), column);
            auto chip = context.subcontext(columns, row, 1);
            comparison result(chip, a, b);
            if constexpr (stage == GenerationStage::constraints) {
                using var = typename context_type::var;
                for (std::size_t i = 0; i < comparison::range_checked_witness_amount; ++i) {
                    lookup(TYPE(var(chip.get_col(i, column_type::witness), chip.get_row(0), false,
                                    var::column_type::witness)),
                           "chunk_16_bits/full");
                }
            }
            return {result.min, result.max};
        }

    public:
        zkevm_codecopy_bbf(context_type &context, const opcode_input_type<FieldType, stage> &state,
                           std::size_t root_calldata_size = 0, bool prove_rollback = false) : base(context, false) {
            // Copy reads destination, length, source. Fixed-width accesses read the
            // offset and, for stores, the value. The first 16 columns are U16 checked.
            constexpr std::size_t reads = fixed_width ? (memory_fault == zkevm_opcode::error_mload ? 1 : 2) : 3;
            std::array<word, reads> operands {};
            constexpr std::array<std::size_t, 3> copy_stack_index {0, 2, 1};
            for (std::size_t row = 0; row < reads; ++row) {
                const auto index = fixed_width ? row : copy_stack_index[row];
                if constexpr (stage == GenerationStage::assignment) {
                    const auto limbs = w_to_16(state.stack_top(index));
                    std::copy(limbs.begin(), limbs.end(), operands[row].begin());
                }
                for (std::size_t i = 0; i < operands[row].size(); ++i)
                    allocate(operands[row][i], i, row);
                if constexpr (stage == GenerationStage::constraints) {
                    lookup(rw::stack_16_bit_lookup(state.call_id(row), state.stack_size(row) - index - 1,
                                                   state.rw_counter(row) + index, TYPE(0), operands[row]),
                           "zkevm_rw_256");
                }
            }
            const auto dst = cap_operand(operands[0], 0);
            bounded_operand len;
            TYPE has_data;
            if constexpr (fixed_width) {
                len = {TYPE(memory_fault == zkevm_opcode::error_mstore8 ? 1 : 32), TYPE(0), TYPE(0)};
                has_data = 1;
            } else {
                len = cap_operand(operands[1], 1);
                has_data = nonzero(len.value, 21, 1);
            }
            TYPE destination = has_data * dst.value;
            allocate(destination, 23, 1);
            const TYPE end = compare(context, 56, 1, destination + len.value, TYPE(codecopy_cost_limit)).min;

            TYPE current_words {};
            if constexpr (stage == GenerationStage::assignment)
                current_words = (state.memory_size() + 31) / 32;
            allocate(current_words, 24, 1);
            std::vector<std::size_t> columns(31);
            std::iota(columns.begin(), columns.end(), 25);
            columns.push_back(63);
            auto expansion_context = context.subcontext(columns, 1, 1);
            const memory_expansion<FieldType, stage, true> expansion(expansion_context, current_words, end, len.value);
            TYPE cost;
            if constexpr (fixed_width)
                cost = 3 + expansion.cost;
            else
                cost = zkevm_common::memory_copy_cost(expansion.length_words, expansion.cost);
            allocate(cost, 62, 1);
            if constexpr (stage == GenerationStage::constraints) {
                constrain(current_words - state.memory_size(1));
                lookup(state.stack_size(1) - reads, "chunk_16_bits/full");
                lookup(1024 - state.stack_size(1), "chunk_16_bits/full");
            }

            if constexpr (out_of_gas) {
                // With end and length capped at 16 MiB, even the largest cost is below
                // 2^30. If a nonempty operand or end was capped, the expansion alone
                // exceeds the 26-bit gas bound, including from the largest prior memory.
                TYPE deficit_lo {}, deficit_hi {};
                if constexpr (stage == GenerationStage::assignment) {
                    const auto available = state.gas();
                    const auto required = std::size_t(cost.to_integral());
                    const auto deficit = required > available ? required - available - 1 : 0;
                    deficit_lo = deficit % radix;
                    deficit_hi = deficit / radix;
                }
                allocate(deficit_lo, 21, 0);
                allocate(deficit_hi, 22, 0);
                lookup(deficit_lo, "chunk_16_bits/full");
                lookup(deficit_hi, "chunk_16_bits/full");
                lookup(TYPE(16383) - deficit_hi, "chunk_16_bits/full");
                if constexpr (stage == GenerationStage::constraints) {
                    constrain(cost - state.gas(1) - 1 - deficit_lo - radix * deficit_hi);
                }
                std::vector<std::size_t> halt_columns(33);
                std::iota(halt_columns.begin(), halt_columns.end(), 16);
                auto halt_context = context.subcontext(halt_columns, 2, 1);
                constexpr auto fault = fixed_width                                ? memory_fault :
                                       source_type == copy_operand_type::calldata ? zkevm_opcode::error_calldatacopy :
                                                                                    zkevm_opcode::error_codecopy;
                zkevm_exception_halt_bbf<FieldType, stage, fault> halt(halt_context, state, prove_rollback);
            } else {
                // Retain the successful execution envelope and ignore a zero-length destination.
                constrain(has_data * dst.saturated);
                constrain(len.saturated);
                lookup(TYPE(63) - has_data * dst.middle_byte, "chunk_16_bits/full");
                lookup(TYPE(63) - len.middle_byte, "chunk_16_bits/full");

                if constexpr (source_type == copy_operand_type::calldata) {
                    // Public root calldata is shorter than the 24-bit saturation boundary.
                    // All source offsets at or beyond its length read a contiguous zero suffix.
                    const auto src = cap_operand(operands[2], 2);
                    TYPE offset = compare(context, 21, 2, src.value, TYPE(root_calldata_size)).min;
                    allocate(offset, 27, 2);
                    if constexpr (stage == GenerationStage::constraints) {
                        const TYPE call = state.call_id(2);
                        const TYPE first_read = state.rw_counter(2) + 3;
                        lookup(frame_copy_tuple<FieldType, stage>(copy_operand_type::calldata, call, offset, first_read,
                                                                  copy_operand_type::memory, call, destination,
                                                                  first_read + len.value, len.value, has_data),
                               "zkevm_call_copy");
                    }
                } else {
                    const auto &source_word = operands[2];
                    const TYPE source_high = std::accumulate(source_word.begin(), source_word.end() - 1, TYPE(0));
                    const TYPE above_code = nonzero(source_high, 16, 2);
                    TYPE source = above_code * radix + (1 - above_code) * source_word.back();
                    allocate(source, 18, 2);
                    TYPE bytecode_size {};
                    if constexpr (stage == GenerationStage::assignment)
                        bytecode_size = state.bytecode_size();
                    allocate(bytecode_size, 19, 2);
                    lookup(bytecode_size, "chunk_16_bits/full");
                    const auto limit = compare(context, 20, 2, source, bytecode_size);
                    TYPE available = limit.max - source;
                    allocate(available, 26, 2);
                    const auto sizes = compare(context, 27, 2, available, len.value);
                    TYPE copied = sizes.min;
                    allocate(copied, 33, 2);
                    TYPE zeroes = len.value - copied;
                    allocate(zeroes, 34, 2);
                    const TYPE has_code = nonzero(copied, 35, 2);
                    const TYPE has_zeroes = nonzero(zeroes, 37, 2);
                    if constexpr (stage == GenerationStage::constraints) {
                        const TYPE call = state.call_id(2);
                        const TYPE code_id = state.bytecode_id(2);
                        const TYPE rw_before = state.rw_counter(2);
                        lookup({TYPE(1), TYPE(0), bytecode_size, TYPE(0), code_id}, "zkevm_bytecode");
                        using copy = copy_table<FieldType, stage>;
                        auto code_row =
                            copy::codecopy_lookup(code_id, source, call, destination, rw_before + 3, copied);
                        for (auto &value : code_row)
                            value = value * has_code;
                        lookup(code_row, "zkevm_copy");
                        auto zero_row =
                            copy::zero_memory_lookup(call, destination + copied, rw_before + 3 + copied, zeroes);
                        for (auto &value : zero_row)
                            value = value * has_zeroes;
                        lookup(zero_row, "zkevm_copy");
                    }
                }
                if constexpr (stage == GenerationStage::constraints) {
                    const TYPE call = state.call_id(2);
                    const TYPE rw_before = state.rw_counter(2);
                    const TYPE code_id = state.bytecode_id(2);
                    constrain(state.pc_next() - state.pc(2) - 1);
                    constrain(state.call_id_next() - call);
                    constrain(state.bytecode_id_next() - code_id);
                    constrain(state.gas(2) - state.gas_next() - cost);
                    constrain(state.memory_size_next() - expansion.next_words);
                    constrain(state.stack_size(2) - state.stack_size_next() - 3);
                    TYPE processed = len.value;
                    if constexpr (source_type == copy_operand_type::calldata)
                        processed += len.value;
                    constrain(state.rw_counter_next() - rw_before - 3 - processed);
                }
            }
        }
    };

    template<typename FieldType, bool out_of_gas = false, copy_operand_type source_type = copy_operand_type::bytecode,
             zkevm_opcode memory_fault = zkevm_opcode::padding>
    class zkevm_codecopy_operation : public opcode_abstract<FieldType> {
        std::size_t root_calldata_size;
        bool prove_rollback;

    public:
        explicit zkevm_codecopy_operation(std::size_t root_calldata_size = 0, bool prove_rollback = false) :
            root_calldata_size(root_calldata_size), prove_rollback(prove_rollback) {
        }
        std::size_t rows_amount() override {
            return 3;
        }
        void fill_context(context<FieldType, GenerationStage::assignment> &context,
                          const opcode_input_type<FieldType, GenerationStage::assignment> &state) override {
            zkevm_codecopy_bbf<FieldType, GenerationStage::assignment, out_of_gas, source_type, memory_fault> operation(
                context, state, root_calldata_size, prove_rollback);
        }
        void fill_context(context<FieldType, GenerationStage::constraints> &context,
                          const opcode_input_type<FieldType, GenerationStage::constraints> &state) override {
            zkevm_codecopy_bbf<FieldType, GenerationStage::constraints, out_of_gas, source_type, memory_fault>
                operation(context, state, root_calldata_size, prove_rollback);
        }
    };
    template<typename FieldType, zkevm_opcode reason>
    using zkevm_fixed_memory_fault_operation =
        zkevm_codecopy_operation<FieldType, true, copy_operand_type::bytecode, reason>;

}    // namespace nil::blueprint::bbf::zkevm_small_field
