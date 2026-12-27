#pragma once

#include <algorithm>

#include <nil/blueprint/zkevm_bbf/small_field/opcodes/abstract_opcode.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/call_frame.hpp>

namespace nil::blueprint::bbf::zkevm_common {
    template<typename FieldType, GenerationStage stage, bool BindStatic = false>
    class limb_end_call : generic_component<FieldType, stage> {
        using typename generic_component<FieldType, stage>::context_type;
        using generic_component<FieldType, stage>::allocate;
        using generic_component<FieldType, stage>::copy_constrain;
        using generic_component<FieldType, stage>::constrain;
        using generic_component<FieldType, stage>::lookup;
        using generic_component<FieldType, stage>::lookup_table;

    public:
        using typename generic_component<FieldType, stage>::TYPE;

        limb_end_call(context_type &context_object,
                      const zkevm_small_field::opcode_input_type<FieldType, stage> &current_state) :
            generic_component<FieldType, stage>(context_object, false) {
            using RW = zkevm_small_field::rw_256_table<FieldType, stage>;
            call_frame_cells<FieldType, stage> frame(context_object, current_state, 24, 0);
            TYPE result {}, copy_size {}, copy_inverse {};
            std::array<TYPE, 2> length {}, child_id {}, input_slack {}, output_slack {}, gas_slack {};
            if constexpr (stage == GenerationStage::assignment) {
                const auto &record = current_state.call_frame;
                const auto split = [](std::size_t value) {
                    return std::array {TYPE(value % 65536), TYPE(value / 65536)};
                };
                const auto count = std::min(record.return_limit, current_state.full_return_size);
                copy_size = count;
                copy_inverse = count == 0 ? TYPE(0) : copy_size.inversed();
                length = split(current_state.full_return_size);
                child_id = split(record.child_id);
                input_slack = split(current_state.full_return_size - count);
                output_slack = split(record.return_limit - count);
                gas_slack = split(record.child_gas - current_state.gas());
                result = current_state.call_status;
            }
            for (std::size_t i = 0; i < 2; ++i) {
                allocate(length[i], i, 0);
                allocate(child_id[i], 2 + i, 0);
                allocate(input_slack[i], 4 + i, 0);
                allocate(output_slack[i], 6 + i, 0);
                allocate(gas_slack[i], 8 + i, 0);
            }
            allocate(result, 10, 0);
            allocate(copy_size, 16, 0);
            allocate(copy_inverse, 17, 0);
            TYPE copying = copy_size * copy_inverse;
            // Invert the length only to select the enabled copy lookup.
            TYPE enabled {};
            if constexpr (stage == GenerationStage::assignment) {
                enabled = copy_size != 0;
            }
            allocate(enabled, 18, 0);
            constrain(enabled - copying);
            constrain(enabled * (enabled - 1));
            constrain((1 - enabled) * copy_size);
            constrain(result * (result - 1));
            constrain(child_id[0] + 65536 * child_id[1] - frame.child_id);
            const TYPE incoming = input_slack[0] + 65536 * input_slack[1];
            const TYPE outgoing = output_slack[0] + 65536 * output_slack[1];
            constrain(length[0] + 65536 * length[1] - copy_size - incoming);
            constrain(frame.return_limit - copy_size - outgoing);
            constrain(incoming * outgoing);
            lookup(TYPE(63) - length[1], "chunk_16_bits/full");
            lookup(TYPE(63) - input_slack[1], "chunk_16_bits/full");
            lookup(TYPE(63) - output_slack[1], "chunk_16_bits/full");
            lookup(TYPE(1023) - child_id[1], "chunk_16_bits/full");
            lookup(TYPE(1023) - gas_slack[1], "chunk_16_bits/full");

            if constexpr (stage == GenerationStage::constraints) {
                const auto call = current_state.call_id(0);
                const auto rw = current_state.rw_counter(0);
                std::array<TYPE, 16> value {};
                value[14] = length[1];
                value[15] = length[0];
                lookup(RW::call_context_read_only_16_bit_lookup(call, std::size_t(call_context_field::returndata_size),
                                                                value),
                       "zkevm_rw_256");
                lookup(RW::call_context_read_only_one_chunk_lookup(call, std::size_t(call_context_field::call_status),
                                                                   result),
                       "zkevm_rw_256");
                value[14] = child_id[1];
                value[15] = child_id[0];
                auto last_call = RW::call_context_read_only_16_bit_lookup(
                    frame.parent_id, std::size_t(call_context_field::lastcall_id), value);
                last_call[3] = rw;
                last_call[4] = TYPE(1);
                lookup(last_call, "zkevm_rw_256");
                lookup(zkevm_small_field::frame_copy_tuple<FieldType, stage>(
                           copy_operand_type::returndata, call, TYPE(0), rw + 1, copy_operand_type::memory,
                           frame.parent_id, frame.return_offset, rw + 1 + copy_size, copy_size, enabled),
                       "zkevm_call_copy");
                lookup(RW::stack_one_chunk_lookup(frame.parent_id, frame.parent_stack, rw + 1 + 2 * copy_size, TYPE(1),
                                                  result),
                       "zkevm_rw_256");

                if constexpr (BindStatic)
                    lookup({TYPE(1), call, rw, current_state.gas_next(), result, length[0] + 65536 * length[1],
                            copy_size, frame.return_offset, frame.parent_id},
                           "zkevm_static_exit");
                lookup(frame.row(), "zkevm_call_frames");
                constrain(call - frame.child_id);
                constrain(current_state.bytecode_id(0) - frame.child_code);
                constrain(frame.child_gas - current_state.gas(0) - gas_slack[0] - 65536 * gas_slack[1]);
                constrain(current_state.call_id_next() - frame.parent_id);
                constrain(current_state.bytecode_id_next() - frame.parent_code);
                constrain(current_state.pc_next() - frame.parent_pc - 1);
                constrain(current_state.stack_size_next() - frame.parent_stack - 1);
                constrain(current_state.memory_size_next() - frame.parent_memory);
                constrain(current_state.gas_next() - frame.retained_gas - current_state.gas(0));
                constrain(current_state.rw_counter_next() - rw - 2 - 2 * copy_size);
            }
        }
    };

}    // namespace nil::blueprint::bbf::zkevm_common
