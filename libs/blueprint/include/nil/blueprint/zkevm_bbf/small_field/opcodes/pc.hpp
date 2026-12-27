#pragma once

#include <nil/blueprint/zkevm_bbf/opcodes/data_context.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <stdexcept>

#include <nil/blueprint/zkevm_bbf/small_field/opcodes/abstract_opcode.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/rw_256.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename FieldType, GenerationStage stage>
    class zkevm_pc_bbf : generic_component<FieldType, stage> {
        using typename generic_component<FieldType, stage>::context_type;
        using typename generic_component<FieldType, stage>::TYPE;
        using generic_component<FieldType, stage>::allocate;
        using generic_component<FieldType, stage>::constrain;
        using generic_component<FieldType, stage>::lookup;

    public:
        zkevm_pc_bbf(context_type &context, const opcode_input_type<FieldType, stage> &current_state) :
            generic_component<FieldType, stage>(context, false) {
            constexpr std::size_t chunk_base = 1 << 16;
            // The current PC is encoded in two limbs, and the next PC must still fit in the field.
            using integral_type = typename FieldType::integral_type;
            const integral_type field_pc_limit = FieldType::modulus - 2u;
            const integral_type limb_pc_limit = std::numeric_limits<std::uint32_t>::max();
            const std::size_t max_pc = std::size_t(std::min(field_pc_limit, limb_pc_limit));
            const std::size_t bound_low = max_pc % chunk_base;
            const std::size_t bound_high = max_pc / chunk_base;

            TYPE pc_low, pc_high, diff_low, diff_high, borrow;
            if constexpr (stage == GenerationStage::assignment) {
                const std::size_t pc = current_state.pc();
                if (pc > max_pc) {
                    throw std::out_of_range("PC and its successor must fit in the zkEVM field");
                }
                const std::size_t pc_low_value = pc % chunk_base;
                const std::size_t diff = max_pc - pc;
                pc_low = pc_low_value;
                pc_high = pc / chunk_base;
                diff_low = diff % chunk_base;
                diff_high = diff / chunk_base;
                borrow = pc_low_value > bound_low;
            }

            // The zkEVM range-checks these columns as 16-bit integers.
            allocate(pc_low, 0, 0);
            allocate(pc_high, 1, 0);
            allocate(diff_low, 2, 0);
            allocate(diff_high, 3, 0);
            allocate(borrow, 4, 0);

            // Prove pc + diff = max_pc as an integer, so reconstruction cannot wrap modulo the field.
            constrain(borrow * (1 - borrow));
            constrain(pc_low + diff_low - bound_low - borrow * chunk_base);
            constrain(pc_high + diff_high + borrow - bound_high);

            if constexpr (stage == GenerationStage::constraints) {
                constrain(current_state.pc(0) - pc_low - pc_high * chunk_base);
                zkevm_common::constrain_scalar_push<true>(context, current_state);
                constrain(current_state.call_id_next() - current_state.call_id(0));
                constrain(current_state.bytecode_id_next() - current_state.bytecode_id(0));

                std::array<TYPE, 16> value {};
                value[14] = pc_high;
                value[15] = pc_low;
                lookup(rw_256_table<FieldType, stage>::stack_16_bit_lookup(current_state.call_id(0),
                                                                           current_state.stack_size(0),
                                                                           current_state.rw_counter(0),
                                                                           TYPE(1),
                                                                           value),
                       "zkevm_rw_256");
            }
        }
    };

    template<typename FieldType>
    class zkevm_pc_operation : public zkevm_common::component_opcode<opcode_abstract<FieldType>, zkevm_pc_bbf, 1> { };
}    // namespace nil::blueprint::bbf::zkevm_small_field
