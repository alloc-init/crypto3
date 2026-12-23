#pragma once

#include <nil/blueprint/zkevm_bbf/opcodes/bounded_memory_range.hpp>
#include <array>
#include <cstddef>
#include <string>

#include <nil/blueprint/bbf/generic.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/copy.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    using zkevm_common::bounded_memory_range;

    template<typename FieldType, GenerationStage stage, std::size_t MaxMemorySize>
    class return_data : public bounded_memory_range<FieldType, stage, MaxMemorySize> {
        using base = bounded_memory_range<FieldType, stage, MaxMemorySize>;
        using generic = generic_component<FieldType, stage>;

    public:
        using typename base::TYPE;

        struct input_type {
            std::array<TYPE, 16> stack_offset;
            std::array<TYPE, 16> stack_length;
            TYPE call_id;
            TYPE memory_rw_counter;
        };

        // The memory counter belongs to the first read in the copy event.
        return_data(typename generic::context_type &context, const input_type &input,
                    const std::string &copy_table_name = "zkevm_copy") :
            base(context, {input.stack_offset, input.stack_length}) {
            if constexpr (stage == GenerationStage::constraints) {
                auto row = copy_table<FieldType, stage>::return_copy_lookup(input.call_id, this->memory_offset,
                                                                            input.memory_rw_counter, this->length);
                for (auto &value : row) {
                    value *= this->has_data;
                }
                context.lookup(row, copy_table_name);
            }
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_small_field
