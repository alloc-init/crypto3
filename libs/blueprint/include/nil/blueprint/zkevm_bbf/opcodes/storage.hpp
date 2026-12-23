#pragma once

#include <nil/blueprint/zkevm_bbf/types/opcode_cost.hpp>
#include <nil/blueprint/zkevm_bbf/types/zkevm_state.hpp>

namespace nil::blueprint::bbf::zkevm_common {
    // The slot and access-list address are identical for the native and both circuit word encodings.
    struct storage_slot {
        zkevm_word_type key, address, current;
        bool warm;
        explicit storage_slot(const zkevm_state &state) :
            key(state.stack_top()), address(state.call_context_address()), current(state.storage(key)),
            warm(state.was_accessed(address, 0, key)) {
        }
    };

    struct storage_write : storage_slot {
        zkevm_word_type original, replacement;
        storage_write_flags flags;
        explicit storage_write(const zkevm_state &state) :
            storage_slot(state), original(state.initial_storage(key)), replacement(state.stack_top(1)),
            flags(original, current, replacement) {
        }
    };

    template<typename Context, typename State, typename Value>
    void storage_transition(Context &ctx, const State &state, std::size_t row, std::size_t popped, const Value &cost) {
        ctx.constrain(state.pc_next() - state.pc(row) - 1, "");
        ctx.constrain(state.gas(row) - state.gas_next() - cost, "");
        ctx.constrain(state.stack_size(row) - state.stack_size_next() - popped, "");
        ctx.constrain(state.memory_size(row) - state.memory_size_next(), "");
        ctx.constrain(state.rw_counter_next() - state.rw_counter(row) - 4, "");
    }
}    // namespace nil::blueprint::bbf::zkevm_common
