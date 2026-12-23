#pragma once

#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <tuple>
#include <utility>
#include <vector>
#include <nil/blueprint/bbf/generic.hpp>

namespace nil::blueprint::bbf::zkevm_common {
    template<class Word>
    std::uint32_t packed_memory_address(const Word &word, std::uint32_t length) {
        if (word > UINT32_MAX - length)
            throw std::length_error("packed memory exceeds uint32 capacity");
        return static_cast<std::uint32_t>(word);
    }

    // The packed RW layout supplies byte sizes to two rows of the same memory-cost circuit.
    template<typename MemoryCost, typename Context, typename T>
    std::pair<T, T> memory_expansion_from_bytes(Context &ctx, const T &before, const T &after) {
        const std::vector<std::size_t> columns {42, 43, 44, 45, 46, 47};
        auto current = ctx.subcontext(columns, 0, 1);
        auto next = ctx.subcontext(columns, 1, 1);
        MemoryCost old_memory(current, before);
        MemoryCost new_memory(next, after);
        return {new_memory.cost - old_memory.cost, (new_memory.word_size - old_memory.word_size) * 32};
    }

    // The packed layout uses byte counts. Both inputs and the branch's nonnegative
    // difference are represented over the integers, including the strict tie rule.
    template<typename Field, GenerationStage Stage>
    void constrain_bounded_memory_max(context<Field, Stage> &ctx, const typename context<Field, Stage>::TYPE &before,
                                      const typename context<Field, Stage>::TYPE &end,
                                      const typename context<Field, Stage>::TYPE &after,
                                      const typename context<Field, Stage>::TYPE &grows, std::size_t row,
                                      std::size_t first_column) {
        static_assert(Field::modulus_bits > 33);
        using T = typename context<Field, Stage>::TYPE;
        auto bounded = [&](const T &value, std::size_t col) {
            T low, high;
            if constexpr (Stage == GenerationStage::assignment) {
                const auto n = value.to_integral();
                if (n > UINT32_MAX)
                    throw std::length_error("packed memory exceeds uint32 capacity");
                low = n & 0xffff;
                high = n >> 16;
            }
            ctx.allocate(low, col, row, column_type::witness);
            ctx.allocate(high, col + 1, row, column_type::witness);
            for (const T &limb : {low, high}) {
                std::vector<T> input {limb};
                ctx.lookup(input, "chunk_16_bits/full");
            }
            ctx.constrain(value - low - 65536 * high, "memory bound");
        };
        bounded(before, first_column);
        bounded(end, first_column + 2);
        ctx.constrain(grows * (grows - 1), "memory grows bit");
        ctx.constrain(after - before - grows * (end - before), "memory maximum");
        bounded(grows * (end - before - 1) + (1 - grows) * (before - end), first_column + 4);
    }

    template<typename Context, typename T>
    void constrain_byte_memory_access(Context &ctx, T &offset, T &length, T &before, T &after, T &grows) {
        ctx.allocate(offset, 32, 0, column_type::witness);
        ctx.allocate(length, 33, 0, column_type::witness);
        ctx.allocate(before, 34, 0, column_type::witness);
        ctx.allocate(after, 35, 0, column_type::witness);
        ctx.allocate(grows, 36, 0, column_type::witness);
        constrain_bounded_memory_max(ctx, before, offset + length, after, grows, 0, 0);
    }

    // The bounded layout represents memory size in words and checks all 256 bits of an address.
    template<typename Field, GenerationStage Stage, std::size_t Bytes, typename Range, typename WordSize,
             typename Maximum, typename MemoryCost>
    class bounded_memory_access : public generic_component<Field, Stage> {
        static_assert(Bytes == 1 || Bytes == 32);
        using base = generic_component<Field, Stage>;

    public:
        using typename base::TYPE;
        decltype(std::declval<Range>().chunks) address_limbs;
        TYPE address, first_row_address, second_row_address, overflow, previous_words, next_words, gas;

        template<typename State>
        bounded_memory_access(typename base::context_type &ctx, const State &state) : base(ctx, false) {
            std::vector<std::size_t> range_columns;
            for (std::size_t i = 0; i < Range::range_checked_witness_amount; ++i)
                range_columns.push_back(i);
            for (std::size_t i = 0; i < Range::non_range_checked_witness_amount; ++i)
                range_columns.push_back(47 - i);
            auto range_ctx = ctx.subcontext(range_columns, 0, 1);
            typename Range::input_type input;
            if constexpr (Stage == GenerationStage::assignment)
                input = state.stack_top();
            Range range(range_ctx, input);
            address_limbs = range.chunks;
            address = range.value;

            // The comparator's three difference limbs occupy columns 19–21, beyond
            // the executor's sixteen globally range-checked opcode columns.
            auto bound_comparison = [&](auto &chip) {
                if constexpr (Stage == GenerationStage::constraints) {
                    using var = typename base::context_type::var;
                    for (std::size_t col = 0; col < Maximum::range_checked_witness_amount; ++col) {
                        this->lookup(TYPE(var(chip.get_col(col, column_type::witness), chip.get_row(0), false,
                                              var::column_type::witness)),
                                     "chunk_16_bits/full");
                    }
                }
            };
            const std::vector<std::size_t> max_columns {19, 20, 21, 42, 43, 44};
            if constexpr (Bytes == 32) {
                auto bounds = ctx.subcontext(max_columns, 0, 1);
                Maximum max_offset(bounds, address, TYPE((1 << 22) - 32));
                bound_comparison(bounds);
                first_row_address = address;
                second_row_address = address;
                this->allocate(first_row_address, 40, 0);
                this->allocate(second_row_address, 40, 1);
                overflow = range.is_overflow + max_offset.gt - range.is_overflow * max_offset.gt;
            } else {
                overflow = range.is_overflow;
            }
            this->allocate(overflow, 45, 1);

            auto size_ctx = ctx.subcontext({0, 1, 2}, 1, 1);
            WordSize touched_words(size_ctx, address + Bytes);
            auto max_ctx = ctx.subcontext(max_columns, 1, 1);
            if constexpr (Stage == GenerationStage::assignment)
                previous_words = (state.memory_size() + 31) / 32;
            this->allocate(previous_words, 46, 1);
            // Earlier copies may have expanded past the fixed-access 4 MiB limit.
            // A 19-bit word count covers that entire range and keeps the quadratic
            // memory cost below the BabyBear modulus.
            TYPE previous_low, previous_high;
            if constexpr (Stage == GenerationStage::assignment) {
                previous_low = previous_words.to_integral() & 65535;
                previous_high = previous_words.to_integral() >> 16;
            }
            this->allocate(previous_low, 15, 1);
            this->allocate(previous_high, 16, 1);
            this->lookup(previous_low, "chunk_16_bits/full");
            this->lookup(previous_high, "chunk_16_bits/full");
            this->lookup(7 - previous_high, "chunk_16_bits/full");
            this->constrain(previous_words - previous_low - 65536 * previous_high);
            Maximum maximum(max_ctx, touched_words.size, previous_words);
            bound_comparison(max_ctx);
            next_words = maximum.max;
            this->allocate(next_words, 47, 1);

            auto old_ctx = ctx.subcontext({3, 4, 5, 6, 7, 8}, 1, 1);
            MemoryCost old_cost(old_ctx, previous_words);
            auto new_ctx = ctx.subcontext({9, 10, 11, 12, 13, 14}, 1, 1);
            MemoryCost new_cost(new_ctx, next_words);
            gas = 3 + new_cost.cost - old_cost.cost;
            this->allocate(gas, 41, 1);
        }
    };

    // A word spans two opcode rows. Memory reads follow the offset read;
    // memory writes follow both stack reads. The bounded layout masks unused RW rows.
    template<bool Write, typename Table, typename Context, typename State, typename T, typename Bytes>
    void lookup_memory_word(Context &ctx, const State &state, const T &first_offset, const T &second_offset,
                            const Bytes &bytes, const char *table_name, const T *enabled = nullptr) {
        for (std::size_t i = 0; i < 32; ++i) {
            const auto row = i / 16;
            const auto &offset = row == 0 ? first_offset : second_offset;
            const T counter = Write ? state.rw_counter(row) + 2 + i : state.rw_counter(row) + i + 1;
            auto tuple = Table::memory_lookup(state.call_id(row), offset + i, counter, T(Write), bytes[i]);
            if (enabled) {
                for (auto &item : tuple)
                    item = item * *enabled;
            }
            ctx.lookup(tuple, table_name);
        }
    }

    template<typename Table, typename Context, typename State, typename T, typename Bytes>
    void lookup_calldata_word(Context &ctx, const State &state, const T &first_offset, const T &second_offset,
                              const Bytes &bytes, const char *table_name, const T *first_enabled = nullptr,
                              const T *second_enabled = nullptr) {
        for (std::size_t i = 0; i < 32; ++i) {
            const auto row = i / 16;
            const auto &offset = row == 0 ? first_offset : second_offset;
            const auto *enabled = row == 0 ? first_enabled : second_enabled;
            if (enabled) {
                ctx.constrain((1 - *enabled) * bytes[i], "");
            }
            auto tuple =
                Table::calldata_r_lookup(state.call_id(row), offset + i, state.rw_counter(row) + i + 1, bytes[i]);
            if (enabled) {
                for (auto &item : tuple)
                    item = item * *enabled;
            }
            ctx.lookup(tuple, table_name);
        }
    }

    inline constexpr unsigned memory_copy_base_gas = 3;
    inline constexpr unsigned memory_copy_word_gas = 3;

    template<typename Context, typename State, typename T>
    void constrain_copy_transition(Context &ctx, const State &state, const T &words, const T &expansion_cost) {
        ctx.constrain(state.pc_next() - state.pc(0) - 1, "");
        ctx.constrain(
            state.gas(0) - state.gas_next() - memory_copy_base_gas - memory_copy_word_gas * words - expansion_cost, "");
        ctx.constrain(state.stack_size(0) - state.stack_size_next() - 3, "");
    }

    template<typename T>
    T memory_copy_cost(const T &words, const T &expansion_cost) {
        return memory_copy_base_gas + memory_copy_word_gas * words + expansion_cost;
    }
}    // namespace nil::blueprint::bbf::zkevm_common
