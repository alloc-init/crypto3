#pragma once

#include <nil/blueprint/zkevm_bbf/opcodes/one_row.hpp>

#include <nil/blueprint/zkevm_bbf/small_field/opcodes/abstract_opcode.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/call_frame.hpp>

namespace nil::blueprint::bbf::zkevm_common {
    template<typename FieldType, GenerationStage stage>
    class limb_start_call : generic_component<FieldType, stage> {
        using typename generic_component<FieldType, stage>::context_type;
        using generic_component<FieldType, stage>::allocate;
        using generic_component<FieldType, stage>::copy_constrain;
        using generic_component<FieldType, stage>::constrain;
        using generic_component<FieldType, stage>::lookup;
        using generic_component<FieldType, stage>::lookup_table;

    public:
        using typename generic_component<FieldType, stage>::TYPE;

        limb_start_call(context_type &context_object,
                        const zkevm_small_field::opcode_input_type<FieldType, stage> &current_state) :
            generic_component<FieldType, stage>(context_object, false) {
            call_frame_cells<FieldType, stage> frame(context_object, current_state, 16, 0);
            TYPE parent_lo {}, parent_hi {}, length_lo {}, length_hi {}, code_inverse {};
            if constexpr (stage == GenerationStage::assignment) {
                parent_lo = current_state.call_frame.parent_id % 65536;
                parent_hi = current_state.call_frame.parent_id / 65536;
                length_lo = current_state.call_frame.calldata_size % 65536;
                length_hi = current_state.call_frame.calldata_size / 65536;
                const TYPE code = current_state.call_frame.child_code;
                code_inverse = code == 0 ? TYPE(0) : code.inversed();
            }
            allocate(parent_lo, 0, 0);
            allocate(parent_hi, 1, 0);
            allocate(length_lo, 2, 0);
            allocate(length_hi, 3, 0);
            allocate(code_inverse, 4, 0);
            if constexpr (stage == GenerationStage::constraints) {
                using RW = zkevm_small_field::rw_256_table<FieldType, stage>;
                lookup(frame.row(), "zkevm_call_frames");
                constrain(current_state.rw_counter(0) - frame.child_id);
                constrain(current_state.call_id(0) - frame.child_id);
                constrain(current_state.call_id_next() - frame.child_id);
                constrain(current_state.bytecode_id_next() - frame.child_code);
                constrain(current_state.gas_next() - frame.child_gas);
                constrain(current_state.pc_next());
                constrain(current_state.stack_size_next());
                constrain(current_state.memory_size_next());
                constrain(current_state.rw_counter_next() - frame.child_id - call_context_readonly_field_amount -
                          frame.calldata_size);
                constrain(frame.identity *
                          (current_state.opcode_next() - opcode_to_number(zkevm_opcode::identity_precompile)));
                constrain(frame.identity * frame.child_code);
                constrain(frame.child_code * code_inverse - (1 - frame.identity));
                constrain(frame.parent_id - parent_lo - 65536 * parent_hi);
                constrain(frame.calldata_size - length_lo - 65536 * length_hi);
                lookup(frame.parent_depth - 2, "chunk_16_bits/full");
                lookup(1024 - frame.parent_depth, "chunk_16_bits/full");
                lookup(RW::call_context_read_only_one_chunk_lookup(
                           frame.parent_id, std::size_t(call_context_field::depth), frame.parent_depth),
                       "zkevm_rw_256");
                lookup(RW::call_context_read_only_one_chunk_lookup(
                           frame.child_id, std::size_t(call_context_field::depth), frame.parent_depth + 1),
                       "zkevm_rw_256");
                lookup(RW::call_context_read_only_one_chunk_lookup(
                           frame.child_id, std::size_t(call_context_field::call_context_value), TYPE(0)),
                       "zkevm_rw_256");

                std::array<TYPE, 16> value {};
                value[14] = parent_hi;
                value[15] = parent_lo;
                lookup(RW::call_context_read_only_16_bit_lookup(frame.child_id,
                                                                std::size_t(call_context_field::parent_id), value),
                       "zkevm_rw_256");
                value[14] = length_hi;
                value[15] = length_lo;
                lookup(RW::call_context_read_only_16_bit_lookup(frame.child_id,
                                                                std::size_t(call_context_field::calldata_size), value),
                       "zkevm_rw_256");
            }
        }
    };

}    // namespace nil::blueprint::bbf::zkevm_common
