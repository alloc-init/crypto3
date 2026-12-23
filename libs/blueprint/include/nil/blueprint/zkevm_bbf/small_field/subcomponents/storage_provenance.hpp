#pragma once

#include <array>
#include <cstddef>
#include <nil/blueprint/bbf/generic.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    // Both storage opcodes publish the accessed address and key on their final execution row.
    // Column 40 on that row belongs to the SSTORE gas cost.
    inline constexpr std::size_t storage_provenance_column(std::size_t index) {
        return index < 8 ? 32 + index : 33 + index;
    }

    template<typename Field, GenerationStage stage, typename Value>
    void publish_storage_access(context<Field, stage> &ctx, std::size_t row, const std::array<Value, 10> &address,
                                const std::array<Value, 16> &key) {
        for (std::size_t i = 0; i < address.size() + key.size(); ++i) {
            Value out = i < address.size() ? address[i] : key[i - address.size()];
            ctx.allocate(out, storage_provenance_column(i), row, column_type::witness);
        }
    }
}    // namespace nil::blueprint::bbf::zkevm_small_field
