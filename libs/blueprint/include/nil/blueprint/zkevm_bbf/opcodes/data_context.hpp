#pragma once

#include <algorithm>
#include <cstddef>
#include <nil/blueprint/bbf/generic.hpp>
#include <nil/blueprint/zkevm_bbf/opcodes/one_row.hpp>
#include <nil/blueprint/zkevm_bbf/types/zkevm_word.hpp>

namespace nil::blueprint::bbf::zkevm_common {
    template<typename Context, typename State, typename Target>
    void constrain_jump(Context &ctx, const State &state, const Target &next_pc, std::size_t gas, std::size_t pops) {
        ctx.constrain(state.pc_next() - next_pc, "");
        ctx.constrain(state.gas(0) - state.gas_next() - gas, "");
        ctx.constrain(state.stack_size(0) - state.stack_size_next() - pops, "");
        ctx.constrain(state.memory_size(0) - state.memory_size_next(), "");
        ctx.constrain(state.rw_counter_next() - state.rw_counter(0) - pops, "");
    }

    template<typename Field, GenerationStage Stage, typename State>
    class jump_destination : generic_component<Field, Stage> {
        using base = generic_component<Field, Stage>;

    public:
        using typename base::TYPE;
        jump_destination(typename base::context_type &ctx, const State &state) : base(ctx, false) {
            if constexpr (Stage == GenerationStage::constraints) {
                this->constrain(state.pc_next() - state.pc(0) - 1);
                this->constrain(state.gas(0) - state.gas_next() - 1);
                this->constrain(state.stack_size(0) - state.stack_size_next());
                this->constrain(state.memory_size(0) - state.memory_size_next());
                this->constrain(state.rw_counter_next() - state.rw_counter(0));
            }
        }
    };

    template<typename Context, typename State>
    void constrain_push(Context &ctx, const State &state, std::size_t immediate_bytes) {
        ctx.constrain(state.pc_next() - state.pc(1) - immediate_bytes - 1, "");
        ctx.constrain(state.gas(1) - state.gas_next() - (immediate_bytes == 0 ? 2 : 3), "");
        ctx.constrain(state.stack_size_next() - state.stack_size(1) - 1, "");
        ctx.constrain(state.memory_size(1) - state.memory_size_next(), "");
        ctx.constrain(state.rw_counter_next() - state.rw_counter(1) - 1, "");
    }

    template<typename Context, typename State>
    void constrain_calldata_word_load(Context &ctx, const State &state, std::size_t row) {
        ctx.constrain(state.pc_next() - state.pc(row) - 1, "");
        ctx.constrain(state.gas(row) - state.gas_next() - 3, "");
        ctx.constrain(state.stack_size_next() - state.stack_size(row), "");
        ctx.constrain(state.memory_size(row) - state.memory_size_next(), "");
    }

    template<typename Context, typename State>
    void constrain_context_size(Context &ctx, const State &state, std::size_t rw_count) {
        ctx.constrain(state.pc_next() - state.pc(0) - 1, "");
        ctx.constrain(state.gas(0) - state.gas_next() - 2, "");
        ctx.constrain(state.stack_size_next() - state.stack_size(0) - 1, "");
        ctx.constrain(state.memory_size(0) - state.memory_size_next(), "");
        ctx.constrain(state.rw_counter_next() - state.rw_counter(0) - rw_count, "");
    }

    template<typename Field, GenerationStage Stage>
    class calldata_size : public generic_component<Field, Stage> {
        using base = generic_component<Field, Stage>;

    public:
        typename base::TYPE value;
        template<typename State>
        calldata_size(typename base::context_type &ctx, const State &state) : base(ctx, false) {
            if constexpr (Stage == GenerationStage::assignment)
                value = state.calldatasize();
            this->allocate(value, 0, 0);
            if constexpr (Stage == GenerationStage::constraints) {
                constrain_context_size(ctx, state, 1);
            }
        }
    };

    // Both layouts push one scalar. Retain their original signs for the stack and memory polynomials.
    template<bool NextFirst = false, typename Context, typename State>
    void constrain_scalar_push(Context &ctx, const State &state) {
        ctx.constrain(state.pc_next() - state.pc(0) - 1, "");
        ctx.constrain(state.gas(0) - state.gas_next() - 2, "");
        if constexpr (NextFirst) {
            ctx.constrain(state.stack_size_next() - state.stack_size(0) - 1, "");
            ctx.constrain(state.memory_size_next() - state.memory_size(0), "");
        } else {
            ctx.constrain(state.stack_size(0) - state.stack_size_next() + 1, "");
            ctx.constrain(state.memory_size(0) - state.memory_size_next(), "");
        }
        ctx.constrain(state.rw_counter_next() - state.rw_counter(0) - 1, "");
    }

    template<typename State, typename Bytes>
    void read_calldata_word(const State &state, std::size_t offset, Bytes &bytes) {
        for (std::size_t i = 0; i < 32; ++i)
            bytes[i] = state.calldata(offset + i);
    }

    template<typename Values, typename T>
    void assign_jump_condition(const zkevm_word_type &condition, Values &limbs, T &sum, T &inverse, T &taken) {
        const auto chunks = w_to_16(condition);
        for (std::size_t i = 0; i < chunks.size(); ++i) {
            limbs[i] = chunks[i];
            sum += chunks[i];
        }
        inverse = sum == 0 ? 0 : sum.inversed();
        taken = sum * inverse;
    }

    template<typename Bytes>
    void assign_word_bytes(Bytes &bytes, const zkevm_word_type &word) {
        const auto octets = w_to_8(word);
        std::copy(octets.begin(), octets.end(), bytes.begin());
    }

    template<bool RangeCheckBytes = false, typename Context, typename Bytes>
    void allocate_word_bytes(Context &ctx, Bytes &bytes, std::size_t first_column) {
        for (std::size_t i = 0; i < 16; ++i) {
            ctx.allocate(bytes[i], first_column + i, 0, column_type::witness);
            ctx.allocate(bytes[16 + i], first_column + i, 1, column_type::witness);
            if constexpr (RangeCheckBytes) {
                for (auto index : {i, i + 16}) {
                    std::vector<typename Context::TYPE> lookup {bytes[index]};
                    ctx.lookup(lookup, "byte_range_table/full");
                }
            }
        }
    }
}    // namespace nil::blueprint::bbf::zkevm_common
