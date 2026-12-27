#pragma once

#include <nil/blueprint/zkevm_bbf/opcodes/call_frame_cells.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/zkevm_state_vars.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/copy.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/rw_256.hpp>
#include <nil/blueprint/zkevm_bbf/types/zkevm_state.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    using zkevm_common::call_frame_cells;

    template<typename FieldType, GenerationStage stage>
    std::vector<typename generic_component<FieldType, stage>::TYPE>
        frame_copy_tuple(copy_operand_type source, auto source_id, auto source_offset, auto source_rw,
                         copy_operand_type destination, auto destination_id, auto destination_offset,
                         auto destination_rw, auto length, auto enabled) {
        using TYPE = typename generic_component<FieldType, stage>::TYPE;
        using Table = copy_table<FieldType, stage>;
        std::vector<TYPE> tuple(Table::get_witness_amount());
        tuple[Table::src_type_index] = enabled * copy_op_to_num(source);
        tuple[Table::src_id_index] = enabled * source_id;
        tuple[Table::src_counter_1_index] = enabled * source_offset;
        tuple[Table::src_counter_2_index] = enabled * source_rw;
        tuple[Table::dst_type_index] = enabled * copy_op_to_num(destination);
        tuple[Table::dst_counter_1_index - 1] = enabled * destination_id;
        tuple[Table::dst_counter_1_index] = enabled * destination_offset;
        tuple[Table::dst_counter_2_index] = enabled * destination_rw;
        tuple[Table::length_index] = enabled * length;
        return tuple;
    }
}    // namespace nil::blueprint::bbf::zkevm_small_field
