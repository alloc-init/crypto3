#pragma once

#include <vector>
#include <nil/blueprint/bbf/generic.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/rw_256.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename Field, GenerationStage Stage>
    struct stack_word_lookup {
        static_assert(Field::modulus_bits > 16, "Stack lookups must represent a full 16-bit limb");
        using TYPE = typename generic_component<Field, Stage>::TYPE;
        static constexpr auto table_name = "zkevm_rw_256";

        static std::vector<TYPE> scalar_row(const TYPE &call, const TYPE &slot, const TYPE &counter, const TYPE &write,
                                            const TYPE &value) {
            return rw_256_table<Field, Stage>::stack_one_chunk_lookup(call, slot, counter, write, value);
        }

        static std::vector<TYPE> row(const TYPE &call, const TYPE &slot, const TYPE &counter, const TYPE &write,
                                     const std::vector<TYPE> &limbs) {
            return rw_256_table<Field, Stage>::stack_16_bit_lookup(call, slot, counter, write, limbs);
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_small_field
