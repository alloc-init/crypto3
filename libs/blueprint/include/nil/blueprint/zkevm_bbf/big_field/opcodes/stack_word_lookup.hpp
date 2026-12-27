#pragma once

#include <vector>

#include <nil/blueprint/zkevm_bbf/util.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/subcomponents/rw_table.hpp>

namespace nil {
    namespace blueprint {
        namespace bbf {
            namespace zkevm_big_field {
                template<typename Field, GenerationStage Stage>
                struct stack_word_lookup {
                    static_assert(Field::modulus_bits > 128, "Packed stack lookups must represent a full 128-bit half");
                    using TYPE = typename generic_component<Field, Stage>::TYPE;
                    static constexpr auto table_name = "zkevm_rw";

                    static std::vector<TYPE> scalar_row(const TYPE &call, const TYPE &slot, const TYPE &counter,
                                                        const TYPE &write,
                                                        const TYPE &value) {
                        return rw_table<Field, Stage>::stack_lookup(call, slot, counter, write, TYPE(0), value);
                    }

                    static std::vector<TYPE> row(const TYPE &call, const TYPE &slot, const TYPE &counter,
                                                 const TYPE &write,
                                                 const std::vector<TYPE> &limbs) {
                        auto [hi, lo] = chunks16_to_chunks128(limbs);
                        return rw_table<Field, Stage>::stack_lookup(call, slot, counter, write, hi, lo);
                    }
                };
            }
        }
    }
} // namespace nil::blueprint::bbf::zkevm_big_field
