#pragma once

#include <array>
#include <cstddef>
#include <stdexcept>

#include <nil/blueprint/zkevm_bbf/input_generators/basic_evm.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/abstract_opcode.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/rw_256.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename FieldType, GenerationStage stage>
    class last_return_data : public generic_component<FieldType, stage> {
        using base = generic_component<FieldType, stage>;
        using base::allocate;
        using base::constrain;
        using base::lookup;
        using typename base::context_type;

        static constexpr std::size_t limb_base = 1u << 16;
        static constexpr std::size_t call_id_bound = 1u << 26;
        static_assert(FieldType::modulus > call_id_bound);

    public:
        using typename base::TYPE;
        static constexpr std::size_t witness_columns = 6;

        TYPE child_id;
        std::array<TYPE, 16> size_word {};
        TYPE size;

        last_return_data(context_type &context, const opcode_input_type<FieldType, stage> &state, const TYPE &parent_id,
                         const TYPE &last_child_read_counter) : base(context, false) {
            std::array<TYPE, 16> child_word {};
            TYPE has_child {}, inverse {};
            if constexpr (stage == GenerationStage::assignment) {
                const auto child = state.lastsubcall_id();
                const auto length = state.returndatasize();
                if (child >= call_id_bound || length >= MAX_ZKEVM_MEMORY_SIZE) {
                    throw std::out_of_range("Return data exceeds the zkEVM call ID or memory bound");
                }
                child_word[14] = child / limb_base;
                child_word[15] = child % limb_base;
                size_word[14] = length / limb_base;
                size_word[15] = length % limb_base;
                has_child = child != 0;
                inverse = child == 0 ? TYPE(0) : TYPE(child).inversed();
            }
            allocate(child_word[14], 0, 0);
            allocate(child_word[15], 1, 0);
            allocate(size_word[14], 2, 0);
            allocate(size_word[15], 3, 0);
            allocate(has_child, 4, 0);
            allocate(inverse, 5, 0);

            child_id = child_word[14] * limb_base + child_word[15];
            size = size_word[14] * limb_base + size_word[15];
            constrain(has_child * (has_child - 1));
            constrain(child_id * inverse - has_child);
            constrain((1 - has_child) * child_id);
            constrain((1 - has_child) * size);
            for (const auto &limb : {child_word[14], child_word[15], size_word[14], size_word[15]}) {
                lookup(limb, "chunk_16_bits/full");
            }
            lookup(TYPE((call_id_bound - 1) / limb_base) - child_word[14], "chunk_16_bits/full");
            lookup(TYPE((MAX_ZKEVM_MEMORY_SIZE - 1) / limb_base) - size_word[14], "chunk_16_bits/full");

            if constexpr (stage == GenerationStage::constraints) {
                using RW = rw_256_table<FieldType, stage>;
                auto last_call = RW::call_context_read_only_16_bit_lookup(
                    parent_id, std::size_t(call_context_field::lastcall_id), child_word);
                last_call[3] = last_child_read_counter;
                lookup(last_call, "zkevm_rw_256");

                auto length = RW::call_context_read_only_16_bit_lookup(
                    child_id, std::size_t(call_context_field::returndata_size), size_word);
                for (auto &value : length) {
                    value *= has_child;
                }
                lookup(length, "zkevm_rw_256");
            }
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_small_field
