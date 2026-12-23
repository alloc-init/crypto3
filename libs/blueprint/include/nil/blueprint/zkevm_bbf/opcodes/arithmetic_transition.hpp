#pragma once

#include <cstddef>
#include <nil/blueprint/zkevm_bbf/types/opcode_exception_rules.hpp>
#include <nil/blueprint/zkevm_bbf/types/opcode_enum.hpp>

namespace nil::blueprint::bbf::zkevm_common {
    // Successful, fixed-price arithmetic consumes its operands and writes one stack word.
    template<class Context, class State>
    void arithmetic_transition(Context &ctx, const State &state, std::size_t row, zkevm_opcode opcode,
                               bool next_memory_first = false) {
        const auto rule = get_opcode_exception_rule(opcode_to_number(opcode));
        if (rule.static_gas == 0 || rule.stack_items == 0)
            throw std::invalid_argument("Expected a fixed-price arithmetic opcode with stack operands");
        ctx.constrain(state.pc_next() - state.pc(row) - 1, "");
        ctx.constrain(state.gas(row) - state.gas_next() - rule.static_gas, "");
        const auto stack_delta = state.stack_size(row) - state.stack_size_next();
        if (rule.stack_items == 1)
            ctx.constrain(stack_delta, "");
        else
            ctx.constrain(stack_delta - (rule.stack_items - 1), "");
        // Preserve the polynomial orientation of existing opcode verification keys.
        if (next_memory_first)
            ctx.constrain(state.memory_size_next() - state.memory_size(row), "");
        else
            ctx.constrain(state.memory_size(row) - state.memory_size_next(), "");
        ctx.constrain(state.rw_counter_next() - state.rw_counter(row) - (rule.stack_items + 1), "");
    }
}    // namespace nil::blueprint::bbf::zkevm_common
