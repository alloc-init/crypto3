#pragma once

#include <algorithm>
#include <array>
#include <stdexcept>
#include <nil/blueprint/zkevm_bbf/input_generators/basic_evm.hpp>
#include <nil/blueprint/zkevm_bbf/opcodes/bounded_memory_range.hpp>
#include <nil/blueprint/zkevm_bbf/opcodes/one_row.hpp>
#include <nil/blueprint/zkevm_bbf/types/opcode_cost.hpp>

namespace nil::blueprint::bbf::zkevm_common {
    template<typename Value>
    struct slice_expansion {
        Value next_size, length_words, cost;
    };

    // Stack words use big-endian U16 limbs on both layouts. The range gadget normalizes
    // an empty slice without truncating the original offset in its stack read.
    template<typename Field, GenerationStage Stage, typename Input, typename State, typename Component>
    void allocate_slice_words(Component &component, Input &input, const State &state) {
        if constexpr (Stage == GenerationStage::assignment) {
            const auto offset = w_to_16(state.stack_top()), length = w_to_16(state.stack_top(1));
            std::copy(offset.begin(), offset.end(), input.stack_offset.begin());
            std::copy(length.begin(), length.end(), input.stack_length.begin());
        }
        for (std::size_t i = 0; i < input.stack_offset.size(); ++i) {
            component.allocate(input.stack_offset[i], i, 0);
            component.allocate(input.stack_length[i], i, 1);
        }
    }

    template<typename Layout, typename Component, typename Input, typename Value>
    void read_slice_words(Component &component, const Input &input, const Value &call, const Value &stack,
                          const Value &rw) {
        component.lookup(
            Layout::row(call, stack - 1, rw, Value(0), {input.stack_offset.begin(), input.stack_offset.end()}),
            Layout::table_name);
        component.lookup(
            Layout::row(call, stack - 2, rw + 1, Value(0), {input.stack_length.begin(), input.stack_length.end()}),
            Layout::table_name);
    }

    template<typename Field, GenerationStage Stage, typename Layout, bool Hash>
    class memory_slice_opcode : public generic_component<Field, Stage> {
        using base = generic_component<Field, Stage>;
        using typename base::TYPE;
        using Range = bounded_memory_range<Field, Stage, MAX_ZKEVM_MEMORY_SIZE>;

    public:
        memory_slice_opcode(typename base::context_type &ctx,
                            const opcode_input_type<Stage, typename Layout::state_view> &state,
                            std::size_t topics = 0) : base(ctx, false) {
            if (topics > 4 || (Hash && topics != 0))
                throw std::invalid_argument("Invalid memory opcode topic count");
            typename Range::input_type input {};
            allocate_slice_words<Field, Stage>(*this, input, state);
            TYPE current, after_pop;
            if constexpr (Stage == GenerationStage::assignment) {
                current = Layout::memory_size(state);
                after_pop = state.stack_size() - 2 - topics;
            }
            this->allocate(current, 32, 0);
            this->allocate(after_pop, 33, 0);
            this->lookup(after_pop, "chunk_16_bits/full");
            this->lookup(TYPE(1022 - topics) - after_pop, "chunk_16_bits/full");

            auto rc = Layout::range_context(ctx);
            const Range slice(rc, input);
            const auto expansion = Layout::template expand<Hash>(ctx, current, slice);
            TYPE cost = Hash ? keccak_cost<TYPE>(expansion.length_words, expansion.cost) :
                               log_cost<TYPE>(topics, slice.length, expansion.cost);
            Layout::allocate_cost(*this, cost);
            if constexpr (Hash) {
                std::array<TYPE, 16> digest {};
                if constexpr (Stage == GenerationStage::assignment) {
                    const auto limbs = w_to_16(state.keccak_result());
                    std::copy(limbs.begin(), limbs.end(), digest.begin());
                }
                for (std::size_t i = 0; i < digest.size(); ++i)
                    this->allocate(digest[i], 16 + i, 0);
                if constexpr (Stage == GenerationStage::constraints) {
                    const auto empty = w_to_16(zkevm_keccak_hash({}));
                    for (std::size_t i = 0; i < digest.size(); ++i)
                        this->constrain((1 - slice.has_data) * (digest[i] - empty[i]));
                    const TYPE rw = state.rw_counter(1), call = state.call_id(1);
                    this->lookup(
                        Layout::row(call, after_pop, rw + 2 + slice.length, TYPE(1), {digest.begin(), digest.end()}),
                        Layout::table_name);
                    Layout::hash_lookup(*this, slice, call, rw, digest);
                }
            } else {
                Layout::log_lookup(*this, state, slice, topics);
            }
            if constexpr (Stage == GenerationStage::constraints) {
                const TYPE rw = state.rw_counter(1), stack = state.stack_size(1);
                read_slice_words<Layout>(*this, input, state.call_id(1), stack, rw);
                this->constrain(stack - after_pop - 2 - topics);
                this->constrain(state.pc_next() - state.pc(1) - 1);
                this->constrain(state.stack_size_next() - after_pop - std::size_t(Hash));
                this->constrain(state.memory_size(1) - current);
                this->constrain(state.memory_size_next() - expansion.next_size);
                this->constrain(state.rw_counter_next() - rw - 2 - topics - std::size_t(Hash) - slice.length);
                this->constrain(state.gas(1) - state.gas_next() - cost);
            }
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_common
