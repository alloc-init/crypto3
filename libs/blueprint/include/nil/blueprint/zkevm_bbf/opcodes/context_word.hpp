#pragma once

#include <array>
#include <cstdint>
#include <stdexcept>
#include <vector>

#include <nil/blueprint/zkevm_bbf/opcodes/abstract_opcode.hpp>
#include <nil/blueprint/zkevm_bbf/types/rw_operation_type.hpp>
#include <nil/blueprint/zkevm_bbf/util.hpp>

namespace nil::blueprint::bbf::zkevm_common {
    // All five local columns must be range-checked as unsigned 16-bit integers by the caller.
    template<typename Field, GenerationStage Stage, typename Layout, bool RangeCheckLocally = false>
    class base_cost_stack_push : public generic_component<Field, Stage> {
        using base = generic_component<Field, Stage>;
        using typename base::context_type;
        using typename base::TYPE;
        using input = opcode_input_type<Stage, typename Layout::state_view>;
        using word = std::array<TYPE, 16>;

    public:
        base_cost_stack_push(context_type &context, const input &state) :
            base_cost_stack_push(context, state, nullptr, 0) {
        }

        base_cost_stack_push(context_type &context, const input &state, const word &value,
                             std::size_t preceding_rw = 0) :
            base_cost_stack_push(context, state, &value, preceding_rw) {
        }

    private:
        base_cost_stack_push(context_type &context, const input &state, const word *value, std::size_t preceding_rw) :
            base(context, false) {
            constexpr std::size_t gas_cost = 2, limb_base = 65536, max_stack_index = 1023;
            constexpr auto max_gas_high = (Layout::gas_bound - 1) / limb_base;
            static_assert(Field::modulus > Layout::gas_bound + gas_cost);
            TYPE gas_low, gas_high, gas_high_remaining, stack_index, stack_remaining;
            if constexpr (Stage == GenerationStage::assignment) {
                if (state.gas() < gas_cost || state.gas() >= Layout::gas_bound || state.stack_size() > max_stack_index)
                    throw std::out_of_range("Stack push requires two gas and a free stack slot within executor bounds");
                const auto remaining = state.gas() - gas_cost;
                gas_low = remaining % limb_base;
                gas_high = remaining / limb_base;
                gas_high_remaining = max_gas_high - remaining / limb_base;
                stack_index = state.stack_size();
                stack_remaining = max_stack_index - state.stack_size();
            }
            this->allocate(gas_low, 0, 0);
            this->allocate(gas_high, 1, 0);
            this->allocate(gas_high_remaining, 2, 0);
            this->allocate(stack_index, 3, 0);
            this->allocate(stack_remaining, 4, 0);
            if constexpr (RangeCheckLocally) {
                for (const auto &cell : {gas_low, gas_high, gas_high_remaining, stack_index, stack_remaining})
                    this->lookup(cell, "chunk_16_bits/full");
            }
            this->constrain(gas_high + gas_high_remaining - max_gas_high);
            this->constrain(stack_index + stack_remaining - max_stack_index);
            if constexpr (Stage == GenerationStage::constraints) {
                this->constrain(state.gas_next() - gas_low - gas_high * limb_base);
                this->constrain(state.gas(0) - state.gas_next() - gas_cost);
                this->constrain(state.pc_next() - state.pc(0) - 1);
                this->constrain(state.stack_size(0) - stack_index);
                this->constrain(state.stack_size_next() - stack_index - 1);
                this->constrain(state.memory_size_next() - state.memory_size(0));
                const TYPE write_counter = value ? state.rw_counter(0) + preceding_rw : state.rw_counter(0);
                this->constrain(value ? state.rw_counter_next() - state.rw_counter(0) - preceding_rw - 1 :
                                        state.rw_counter_next() - state.rw_counter(0) - 1);
                this->constrain(state.call_id_next() - state.call_id(0));
                Layout::preserve_code(*this, state);
                word remaining {};
                remaining[14] = gas_high;
                remaining[15] = gas_low;
                const auto &limbs = value ? *value : remaining;
                this->lookup(
                    Layout::row(state.call_id(0), stack_index, write_counter, TYPE(1), {limbs.begin(), limbs.end()}),
                    Layout::table_name);
            }
        }
    };

    template<typename Field, GenerationStage Stage, typename Layout, call_context_field Source>
    class context_word_push : public generic_component<Field, Stage> {
        using base = generic_component<Field, Stage>;
        using typename base::TYPE;

    public:
        context_word_push(typename base::context_type &context,
                          const opcode_input_type<Stage, typename Layout::state_view> &state) : base(context, false) {
            constexpr bool address = Source == call_context_field::call_context_address;
            static_assert(address || Source == call_context_field::call_context_value);
            constexpr std::size_t skip = address ? 6 : 0, width = 16 - skip;
            std::array<TYPE, 16> value {};
            if constexpr (Stage == GenerationStage::assignment) {
                const auto native = address ? state.call_context_address() : state.call_context_value();
                if (address && (native >> 160) != 0)
                    throw std::out_of_range("ADDRESS requires a 160-bit call-context address");
                const auto chunks = w_to_16(native);
                for (std::size_t i = skip; i < value.size(); ++i)
                    value[i] = chunks[i];
            }
            for (std::size_t i = skip; i < value.size(); ++i)
                this->allocate(value[i], i - skip, 0);
            if constexpr (Stage == GenerationStage::constraints)
                this->lookup(Layout::context_row(state.call_id(0), Source, value), Layout::table_name);
            auto push_context = context.subcontext({width, width + 1, width + 2, width + 3, width + 4}, 0, 1);
            base_cost_stack_push<Field, Stage, Layout, (width + 5 > Layout::u16_columns)> push(push_context, state,
                                                                                               value);
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_common
