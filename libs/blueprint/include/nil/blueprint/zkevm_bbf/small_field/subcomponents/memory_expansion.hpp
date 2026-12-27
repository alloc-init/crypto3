#pragma once

#include <cstddef>

#include <nil/blueprint/zkevm_bbf/input_generators/basic_evm.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/max_30.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/memory_cost.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/word_size.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename FieldType, GenerationStage stage, bool codecopy_cost_window = false>
    class memory_expansion : public generic_component<FieldType, stage> {
        using base = generic_component<FieldType, stage>;
        using base::allocate;
        using base::constrain;
        using base::lookup;
        using typename base::context_type;

        static constexpr std::size_t limb_base = 1u << 16;
        static constexpr std::size_t max_memory_words = MAX_ZKEVM_MEMORY_SIZE / 32;

    public:
        using typename base::TYPE;

        TYPE length_words;
        TYPE next_words;
        TYPE cost;

        // The end and length must come from a bounded memory range in bytes.
        memory_expansion(context_type &context, const TYPE &current_words, const TYPE &end, const TYPE &length) :
            base(context, false) {
            using WordSize = word_size<FieldType, stage>;
            using Max = max_30<FieldType, stage>;
            using MemoryCost = memory_cost<FieldType, stage>;

            auto end_context = context.subcontext({0, 1, 2}, 0, 1);
            const WordSize required(end_context, end);
            range_check_columns(end_context, 1, 2);
            auto length_context = context.subcontext({3, 4, 5}, 0, 1);
            const WordSize copying(length_context, length);
            range_check_columns(length_context, 1, 2);
            length_words = copying.size;

            auto max_context = context.subcontext({6, 7, 8, 9, 10, 11}, 0, 1);
            const Max expanded(max_context, current_words, required.size);
            range_check_columns(max_context, 0, Max::range_checked_witness_amount);
            next_words = expanded.max;
            allocate(next_words, 30, 0);

            auto old_context = context.subcontext({12, 13, 14, 15, 16, 17}, 0, 1);
            const MemoryCost previous(old_context, current_words);
            range_check_columns(old_context, 0, MemoryCost::range_checked_witness_amount());
            auto new_context = context.subcontext({18, 19, 20, 21, 22, 23}, 0, 1);
            const MemoryCost next(new_context, next_words);
            range_check_columns(new_context, 0, MemoryCost::range_checked_witness_amount());
            cost = next.cost - previous.cost;

            range_check_word_count(current_words, 24, true);
            range_check_word_count(required.size, 26, false);
            range_check_word_count(length_words, 28, false);
        }

    private:
        void range_check_columns(context_type &chip, std::size_t start, std::size_t count) {
            if constexpr (stage == GenerationStage::constraints) {
                using var = typename context_type::var;
                for (std::size_t i = start; i < start + count; ++i) {
                    const auto column = chip.get_col(i, column_type::witness);
                    lookup(TYPE(var(column, chip.get_row(0), false, var::column_type::witness)), "chunk_16_bits/full");
                }
            }
        }

        void range_check_word_count(const TYPE &words, std::size_t column, bool current) {
            constexpr auto high_limit = max_memory_words / limb_base;
            static_assert(high_limit == 2 && max_memory_words % limb_base == 0);

            TYPE low {}, high {};
            if constexpr (stage == GenerationStage::assignment) {
                low = words.to_integral() % limb_base;
                high = words.to_integral() / limb_base;
            }
            allocate(low, column, 0);
            allocate(high, column + 1, 0);
            lookup(low, "chunk_16_bits/full");
            lookup(high, "chunk_16_bits/full");
            constrain(words - high * limb_base - low);
            if constexpr (codecopy_cost_window) {
                // CODECOPY can leave almost 8 MiB allocated. The caller caps end and
                // length at 16 MiB. A 20-bit word count makes ceil(bytes/32) unique.
                lookup(TYPE(current ? 4 : 15) - high, "chunk_16_bits/full");
                if (current) {
                    TYPE high_product = high * (high - 1) * (high - 2);
                    allocate(high_product, 31, 0);
                    constrain(high_product * (high - 3) * low);
                }
            } else {
                lookup(TYPE(high_limit) - high, "chunk_16_bits/full");
                constrain(high * (high - 1) * low);
            }
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_small_field
