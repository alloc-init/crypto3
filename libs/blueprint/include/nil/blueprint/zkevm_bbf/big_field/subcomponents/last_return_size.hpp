#pragma once

#include <nil/blueprint/zkevm_bbf/big_field/subcomponents/rw_table.hpp>

namespace nil::blueprint::bbf::zkevm_big_field {
    template<typename Field, GenerationStage Stage>
    class last_return_size : generic_component<Field, Stage> {
        using base = generic_component<Field, Stage>;

    public:
        using typename base::TYPE;
        TYPE child, size;

        template<class State>
        last_return_size(typename base::context_type &ctx, const State &state, std::size_t counter_offset) :
            base(ctx, false) {
            TYPE has_child, inverse;
            if constexpr (Stage == GenerationStage::assignment) {
                child = state.lastsubcall_id();
                size = state.returndatasize();
                has_child = !child.is_zero();
                inverse = child.is_zero() ? TYPE(0) : child.inversed();
            }
            this->allocate(child, 0, 0);
            this->allocate(size, 1, 0);
            this->allocate(has_child, 2, 0);
            this->allocate(inverse, 3, 0);
            this->constrain(has_child - child * inverse);
            this->constrain((1 - has_child) * child);
            this->constrain((1 - has_child) * size);
            if constexpr (Stage == GenerationStage::constraints) {
                using table = rw_table<Field, Stage>;
                this->lookup(
                    table::call_context_editable_lookup(state.call_id(0), std::size_t(call_context_field::lastcall_id),
                                                        state.rw_counter(0) + counter_offset, TYPE(0), TYPE(0), child),
                    "zkevm_rw");
                auto size_row =
                    table::call_context_lookup(child, std::size_t(call_context_field::returndata_size), TYPE(0), size);
                for (auto &entry : size_row)
                    entry *= has_child;
                this->lookup(size_row, "zkevm_rw");
            }
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_big_field
