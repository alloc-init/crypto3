#pragma once

#include <numeric>
#include <stdexcept>
#include <variant>

#include <nil/blueprint/bbf/generic.hpp>
#include <nil/blueprint/zkevm_bbf/types/zkevm_state.hpp>

namespace nil::blueprint::bbf::zkevm_common {
    // A unique entry per child connects its opening and closing execution steps.
    template<typename FieldType, GenerationStage stage>
    class call_frames : public generic_component<FieldType, stage> {
        using base = generic_component<FieldType, stage>;
        using base::allocate;
        using base::constrain;
        using base::lookup;
        using base::lookup_table;

    public:
        using typename base::context_type;
        using typename base::TYPE;
        using input_type =
            std::conditional_t<stage == GenerationStage::assignment, std::vector<zkevm_call_frame>, std::monostate>;
        static constexpr std::size_t fields = std::tuple_size_v<decltype(zkevm_call_frame {}.values())>;
        static constexpr std::size_t witnesses = fields + 5;

        call_frames(context_type &context, const input_type &frames, std::size_t capacity) : base(context, false) {
            if constexpr (stage == GenerationStage::assignment) {
                if (frames.size() > capacity) {
                    throw std::invalid_argument("Call frame capacity exceeded");
                }
            }
            TYPE previous_active = 0;
            TYPE previous_child = 0;
            for (std::size_t row = 0; row <= capacity; ++row) {
                std::array<TYPE, fields> values {};
                TYPE active {}, child_low {}, child_high {}, delta_low {}, delta_high {};
                if constexpr (stage == GenerationStage::assignment) {
                    if (row != 0 && row <= frames.size()) {
                        const auto &frame = frames[row - 1];
                        const std::size_t previous = row == 1 ? 0 : frames[row - 2].child_id;
                        if (frame.child_id <= previous || frame.child_id >= (1u << 26)) {
                            throw std::invalid_argument("Call frame identifiers must increase and fit 26 bits");
                        }
                        auto data = frame.values();
                        std::copy(data.begin(), data.end(), values.begin());
                        active = 1;
                        child_low = frame.child_id % 65536;
                        child_high = frame.child_id / 65536;
                        delta_low = (frame.child_id - previous - 1) % 65536;
                        delta_high = (frame.child_id - previous - 1) / 65536;
                    }
                }
                allocate(active, 0, row);
                for (std::size_t col = 0; col < fields; ++col) {
                    allocate(values[col], col + 1, row);
                    constrain((1 - active) * values[col]);
                }
                allocate(child_low, fields + 1, row);
                allocate(child_high, fields + 2, row);
                allocate(delta_low, fields + 3, row);
                allocate(delta_high, fields + 4, row);
                if (row == 0) {
                    constrain(active);
                } else {
                    constrain(active * (active - 1));
                    if (row != 1) {
                        constrain(active * (1 - previous_active));
                    }
                    constrain(values[0] - child_low - 65536 * child_high);
                    constrain(active * (values[0] - previous_child - 1 - delta_low - 65536 * delta_high));
                    lookup(child_low, "chunk_16_bits/full");
                    lookup(child_high, "chunk_16_bits/full");
                    lookup(TYPE(1023) - child_high, "chunk_16_bits/full");
                    lookup(delta_low, "chunk_16_bits/full");
                    lookup(delta_high, "chunk_16_bits/full");
                    lookup(TYPE(1023) - delta_high, "chunk_16_bits/full");
                }
                previous_active = active;
                previous_child = values[0];
            }
            std::vector<std::size_t> columns(fields + 1);
            std::iota(columns.begin(), columns.end(), 0);
            lookup_table("zkevm_call_frames", columns, 0, capacity + 1);
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_common
