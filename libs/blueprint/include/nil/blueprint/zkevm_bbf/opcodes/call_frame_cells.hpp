#pragma once

#include <array>
#include <vector>
#include <nil/blueprint/bbf/generic.hpp>

namespace nil::blueprint::bbf::zkevm_common {
    template<typename FieldType, GenerationStage stage>
    class call_frame_cells : public generic_component<FieldType, stage> {
        using base = generic_component<FieldType, stage>;
        using base::allocate;

    public:
        using typename base::context_type;
        using typename base::TYPE;
        TYPE child_id, parent_id, parent_code, parent_pc, parent_stack, parent_memory, return_offset, return_limit,
            retained_gas, child_gas, child_code, calldata_size, identity, parent_depth;

        template<class State>
        call_frame_cells(context_type &context, const State &state, std::size_t column, std::size_t row) :
            base(context, false) {
            std::array cells {&child_id,      &parent_id,     &parent_code,  &parent_pc,    &parent_stack,
                              &parent_memory, &return_offset, &return_limit, &retained_gas, &child_gas,
                              &child_code,    &calldata_size, &identity,     &parent_depth};
            for (std::size_t i = 0; i < cells.size(); ++i) {
                if constexpr (stage == GenerationStage::assignment) {
                    *cells[i] = state.call_frame.values()[i];
                }
                allocate(*cells[i], column + i, row);
            }
        }

        std::vector<TYPE> row() const {
            return {TYPE(1),      child_id,      parent_id,     parent_code,  parent_pc,
                    parent_stack, parent_memory, return_offset, return_limit, retained_gas,
                    child_gas,    child_code,    calldata_size, identity,     parent_depth};
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_common
