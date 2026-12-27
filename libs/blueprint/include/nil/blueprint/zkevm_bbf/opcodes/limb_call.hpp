#pragma once

#include <algorithm>
#include <array>

#include <nil/blueprint/zkevm_bbf/input_generators/basic_evm.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/abstract_opcode.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/call_frame.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/memory_cost.hpp>

namespace nil::blueprint::bbf::zkevm_common {
    template<typename FieldType, GenerationStage stage, bool Static = false, bool AuthenticateTarget = Static>
    class limb_call : generic_component<FieldType, stage> {
        using base = generic_component<FieldType, stage>;
        using base::allocate;
        using base::constrain;
        using base::lookup;
        using typename base::context_type;
        using typename base::TYPE;
        using input_type = zkevm_small_field::opcode_input_type<FieldType, stage>;
        using RW = zkevm_small_field::rw_256_table<FieldType, stage>;

        static constexpr std::size_t operands = Static ? 6 : 7;

        struct memory_slice {
            TYPE offset, length, nonempty, words;
        };

        TYPE bounded(std::size_t column, std::size_t row, std::size_t value, std::size_t max_high) {
            TYPE lo {}, hi {};
            if constexpr (stage == GenerationStage::assignment) {
                lo = value % 65536;
                hi = value / 65536;
            }
            allocate(lo, column, row);
            allocate(hi, column + 1, row);
            lookup(lo, "chunk_16_bits/full");
            lookup(hi, "chunk_16_bits/full");
            lookup(TYPE(max_high) - hi, "chunk_16_bits/full");
            return lo + 65536 * hi;
        }

        TYPE nonzero(TYPE value, std::size_t column, std::size_t row) {
            TYPE flag {}, inverse {};
            if constexpr (stage == GenerationStage::assignment) {
                flag = value != 0;
                inverse = value == 0 ? TYPE(0) : value.inversed();
            }
            allocate(flag, column, row);
            allocate(inverse, column + 1, row);
            constrain(flag * (flag - 1));
            constrain(value * inverse - flag);
            constrain((1 - flag) * value);
            return flag;
        }

        std::array<TYPE, 16> read(const input_type &state, std::size_t row, std::size_t column, std::size_t depth) {
            std::array<TYPE, 16> word {};
            if constexpr (stage == GenerationStage::assignment) {
                const auto limbs = w_to_16(state.stack_top(depth));
                std::copy(limbs.begin(), limbs.end(), word.begin());
            }
            for (std::size_t i = 0; i < word.size(); ++i) {
                allocate(word[i], column + i, row);
                if (column != 0) {
                    lookup(word[i], "chunk_16_bits/full");
                }
            }
            if constexpr (stage == GenerationStage::constraints) {
                lookup(RW::stack_16_bit_lookup(state.call_id(row), state.stack_size(row) - 1 - depth,
                                               state.rw_counter(row) + depth, TYPE(0), word),
                       "zkevm_rw_256");
            }
            return word;
        }

        memory_slice read_slice(const input_type &state, std::size_t row, std::size_t depth) {
            auto offset = read(state, row, 0, depth);
            auto length = read(state, row, 16, depth + 1);
            TYPE offset_value {}, words {}, remainder {};
            if constexpr (stage == GenerationStage::assignment) {
                const auto len = std::size_t(state.stack_top(depth + 1));
                const auto off = len == 0 ? 0 : std::size_t(state.stack_top(depth));
                offset_value = off;
                words = (off + len + 31) / 32;
                remainder = (off + len + 31) % 32;
            }
            TYPE offset_high_sum {}, length_high_sum {};
            for (std::size_t i = 0; i < 14; ++i) {
                offset_high_sum += offset[i];
                length_high_sum += length[i];
            }
            allocate(offset_value, 32, row);
            allocate(words, 33, row);
            allocate(remainder, 34, row);
            const TYPE length_value = length[15] + 65536 * length[14];
            const TYPE nonempty = nonzero(length_value, 35, row);
            constrain(length_high_sum);
            lookup(TYPE(63) - length[14], "chunk_16_bits/full");
            constrain(nonempty * offset_high_sum);
            constrain(offset_value - nonempty * (offset[15] + 65536 * offset[14]));
            lookup(nonempty * (TYPE(63) - offset[14]), "chunk_16_bits/full");
            constrain(32 * words + remainder - offset_value - length_value - 31);
            lookup(remainder, "chunk_16_bits/full");
            lookup(TYPE(31) - remainder, "chunk_16_bits/full");
            return {offset_value, length_value, nonempty, words};
        }

    public:
        limb_call(context_type &context, const input_type &state) : base(context, false) {
            const auto args = read_slice(state, 0, operands - 4);
            const auto output = read_slice(state, 1, operands - 2);
            TYPE old_words {}, expanded_words {}, mem_gas {}, args_length {}, return_offset {}, return_length {};
            std::array<std::size_t, 3> sizes {};
            std::size_t max_words = 0;
            if constexpr (stage == GenerationStage::assignment) {
                sizes = {(state.memory_size() + 31) / 32, std::size_t(args.words.to_integral()),
                         std::size_t(output.words.to_integral())};
                max_words = std::max({sizes[0], sizes[1], sizes[2]});
                old_words = sizes[0];
                expanded_words = max_words;
                args_length = args.length;
                return_offset = output.offset;
                return_length = output.length;
            }
            allocate(old_words, 30, 2);
            allocate(expanded_words, 31, 2);
            allocate(args_length, 32, 2);
            allocate(return_offset, 33, 2);
            allocate(return_length, 34, 2);
            constrain(args_length - args.length);
            constrain(return_offset - output.offset);
            constrain(return_length - output.length);
            constrain(expanded_words - bounded(35, 2, max_words, 1));
            std::array<TYPE, 3> limits {old_words, args.words, output.words};
            for (std::size_t i = 0; i < limits.size(); ++i) {
                constrain(expanded_words - limits[i] - bounded(37 + 2 * i, 2, max_words - sizes[i], 1));
            }
            constrain((expanded_words - old_words) * (expanded_words - args.words) * (expanded_words - output.words));
            auto old_cost_context = context.subcontext({0, 1, 2, 3, 4, 5}, 2, 1);
            auto new_cost_context = context.subcontext({6, 7, 8, 9, 10, 11}, 2, 1);
            zkevm_small_field::memory_cost<FieldType, stage> old_cost(old_cost_context, old_words);
            zkevm_small_field::memory_cost<FieldType, stage> new_cost(new_cost_context, expanded_words);
            if constexpr (stage == GenerationStage::assignment) {
                mem_gas = TYPE(state.gas()) - new_cost.cost + old_cost.cost;
            }
            allocate(mem_gas, 43, 2);
            if constexpr (stage == GenerationStage::constraints) {
                constrain(old_words - state.memory_size(2));
                constrain(state.gas(2) - mem_gas - new_cost.cost + old_cost.cost);
                const TYPE child_id = state.rw_counter(0) + operands + args.length;
                lookup(zkevm_small_field::frame_copy_tuple<FieldType, stage>(
                           copy_operand_type::memory, state.call_id(0), args.offset, state.rw_counter(0) + operands,
                           copy_operand_type::calldata, child_id, TYPE(0),
                           child_id + call_context_readonly_field_amount, args.length, args.nonempty),
                       "zkevm_call_copy");
            }

            const auto requested_gas = read(state, 3, 0, 0);
            TYPE gas_high {}, overflow_high {}, warm {}, gas_remainder {}, forwarded {};
            std::size_t capped = 0, cap_value = 0, available_value = 0, request_slack = 0;
            if constexpr (stage == GenerationStage::assignment) {
                const auto gas_word = state.stack_top();
                const auto high = std::size_t(requested_gas[14].to_integral());
                gas_high = high % 1024;
                overflow_high = high / 1024;
                warm = state.call_access_gas == 100;
                available_value = std::size_t(mem_gas.to_integral()) - state.call_access_gas;
                gas_remainder = available_value % 64;
                cap_value = available_value - available_value / 64;
                capped = gas_word > cap_value ? cap_value : std::size_t(gas_word);
                forwarded = capped;
                if (gas_word < (1u << 26)) {
                    request_slack = std::size_t(gas_word) - capped;
                }
            }
            allocate(gas_high, 16, 3);
            allocate(overflow_high, 17, 3);
            allocate(warm, 20, 3);
            allocate(gas_remainder, 21, 3);
            allocate(forwarded, 22, 3);
            TYPE overflow_sum = overflow_high;
            for (std::size_t i = 0; i < 14; ++i) {
                overflow_sum += requested_gas[i];
            }
            const auto overflow = nonzero(overflow_sum, 18, 3);
            lookup(gas_high, "chunk_16_bits/full");
            lookup(TYPE(1023) - gas_high, "chunk_16_bits/full");
            lookup(overflow_high, "chunk_16_bits/full");
            lookup(TYPE(63) - overflow_high, "chunk_16_bits/full");
            constrain(requested_gas[14] - gas_high - 1024 * overflow_high);
            constrain(warm * (warm - 1));
            lookup(gas_remainder, "chunk_16_bits/full");
            lookup(TYPE(63) - gas_remainder, "chunk_16_bits/full");
            const auto available = bounded(23, 3, available_value, 1023);
            const auto quotient = bounded(25, 3, available_value / 64, 15);
            constrain(available - mem_gas + 2600 - 2500 * warm);
            constrain(available - 64 * quotient - gas_remainder);
            const TYPE cap = available - quotient;
            const TYPE request = requested_gas[15] + 65536 * gas_high;
            constrain(cap - forwarded - bounded(27, 3, cap_value - capped, 1023));
            const TYPE slack = bounded(29, 3, request_slack, 1023);
            constrain((1 - overflow) * (request - forwarded) - slack);
            constrain((cap - forwarded) * (slack + overflow));
            constrain(forwarded - bounded(31, 3, capped, 1023));

            const auto target = read(state, 4, 0, 1);
            // Value transfer and its stipend require account-state constraints.
            if constexpr (!Static) {
                const auto value = read(state, 4, 16, 2);
                for (const auto &limb : value)
                    constrain(limb);
            }
            call_frame_cells<FieldType, stage> frame(context, state, 40, 4);
            TYPE upper_sum {};
            for (std::size_t i = 6; i < 15; ++i) {
                upper_sum += target[i];
            }
            const auto upper_nonzero = nonzero(upper_sum, 32, 4);
            const auto low_nonfour = nonzero(target[15] - 4, 34, 4);
            constrain(frame.identity - (1 - upper_nonzero) * (1 - low_nonfour));
            constrain(frame.identity * (1 - warm));
            TYPE reserved_slack {};
            if constexpr (stage == GenerationStage::assignment) {
                if (!AuthenticateTarget && upper_sum == 0 && state.call_frame.identity == 0) {
                    const auto low = std::size_t(target[15].to_integral());
                    reserved_slack = low >= 18 ? low - 18 : 65536;
                }
            }
            allocate(reserved_slack, 36, 4);
            TYPE gas_after_memory {};
            if constexpr (stage == GenerationStage::assignment) {
                gas_after_memory = mem_gas;
            }
            allocate(gas_after_memory, 37, 4);
            constrain(gas_after_memory - mem_gas);
            lookup(reserved_slack, "chunk_16_bits/full");
            if constexpr (!AuthenticateTarget)
                constrain((1 - upper_nonzero) * (1 - frame.identity) * (target[15] - 18 - reserved_slack));
            constrain(frame.calldata_size - args_length);
            constrain(frame.return_offset - return_offset);
            constrain(frame.return_limit - return_length);
            constrain(frame.retained_gas - available + forwarded);
            constrain(frame.child_gas - forwarded);
            constrain(frame.parent_memory - expanded_words);

            if constexpr (stage == GenerationStage::constraints) {
                std::array<TYPE, 10> address;
                std::copy(target.begin() + 6, target.end(), address.begin());
                lookup(RW::call_context_read_only_16_bit_lookup(
                           frame.child_id, std::size_t(call_context_field::call_context_address), address),
                       "zkevm_rw_256");
                if constexpr (AuthenticateTarget) {
                    // The active contract and the identity precompile are warm in both protocols.
                    // The same-address branch must execute precisely its caller's authenticated code.
                    lookup({TYPE(1), frame.parent_id, frame.child_id, frame.parent_code, state.pc(4), state.gas(4),
                            frame.child_gas, frame.calldata_size},
                           "zkevm_static_entry");
                    constrain(1 - warm);
                    constrain((1 - frame.identity) * (frame.child_code - frame.parent_code));
                    auto parent_address = RW::call_context_read_only_16_bit_lookup(
                        frame.parent_id, std::size_t(call_context_field::call_context_address), address);
                    for (auto &entry : parent_address)
                        entry *= 1 - frame.identity;
                    lookup(parent_address, "zkevm_rw_256");
                    lookup(state.stack_size(4) - operands, "chunk_16_bits/full");
                    lookup(TYPE(1024) - state.stack_size(4), "chunk_16_bits/full");
                }
                lookup(frame.row(), "zkevm_call_frames");
                constrain(frame.parent_id - state.call_id(4));
                constrain(frame.parent_code - state.bytecode_id(4));
                constrain(frame.parent_pc - state.pc(4));
                constrain(frame.parent_stack - state.stack_size(4) + operands);
                constrain(state.opcode_next() - opcode_to_number(zkevm_opcode::start_call));
                constrain(state.pc_next() - frame.parent_pc);
                constrain(state.bytecode_id_next() - frame.parent_code);
                constrain(state.call_id_next() - frame.child_id);
                constrain(state.stack_size_next() - frame.parent_stack);
                constrain(state.memory_size_next() - frame.parent_memory);
                constrain(state.rw_counter_next() - frame.child_id);
                constrain(frame.child_id - state.rw_counter(4) - operands - frame.calldata_size);
                constrain(state.gas_next() - gas_after_memory);
            }
        }
    };

}    // namespace nil::blueprint::bbf::zkevm_common
