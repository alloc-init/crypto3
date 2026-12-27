#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <stdexcept>

#include <nil/blueprint/zkevm_bbf/small_field/opcodes/abstract_opcode.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/rw_256.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename FieldType, GenerationStage stage>
    class zkevm_identity_precompile_bbf : generic_component<FieldType, stage> {
        using typename generic_component<FieldType, stage>::context_type;
        using typename generic_component<FieldType, stage>::TYPE;
        using generic_component<FieldType, stage>::allocate;
        using generic_component<FieldType, stage>::constrain;
        using generic_component<FieldType, stage>::lookup;

    public:
        zkevm_identity_precompile_bbf(context_type &context, const opcode_input_type<FieldType, stage> &state) :
            generic_component<FieldType, stage>(context, false) {
            constexpr std::size_t limb_base = 1u << 16;
            std::array<TYPE, 16> input_word {}, output_word {};
            TYPE success;
            std::size_t input = 0, output = 0;
            if constexpr (stage == GenerationStage::assignment) {
                input = state.calldatasize();
                output = state.returndatasize();
                success = state.additional_input();
            }
            using integral_type = typename FieldType::integral_type;
            const integral_type field_limit = FieldType::modulus - 1u;
            const integral_type word_limit = std::numeric_limits<std::uint32_t>::max();
            const auto max_length = std::size_t(std::min(field_limit, word_limit));
            const auto bound_low = max_length % limb_base;
            const auto bound_high = max_length / limb_base;
            const auto allocate_length = [&](std::array<TYPE, 16> &word, std::size_t length, std::size_t column) {
                TYPE slack_low, slack_high, carry;
                if constexpr (stage == GenerationStage::assignment) {
                    if (length > max_length) {
                        throw std::out_of_range("IDENTITY call length must fit in the zkEVM field and two limbs");
                    }
                    const auto slack = max_length - length;
                    word[14] = length / limb_base;
                    word[15] = length % limb_base;
                    slack_low = slack % limb_base;
                    slack_high = slack / limb_base;
                    carry = length % limb_base > bound_low;
                }
                // All five cells are 16-bit range-checked by the EVM. The limb sum proves a canonical length.
                allocate(word[14], column, 0);
                allocate(word[15], column + 1, 0);
                allocate(slack_low, column + 2, 0);
                allocate(slack_high, column + 3, 0);
                allocate(carry, column + 4, 0);
                constrain(carry * (carry - 1));
                constrain(word[15] + slack_low - bound_low - carry * limb_base);
                constrain(word[14] + slack_high + carry - bound_high);
            };
            allocate_length(input_word, input, 0);
            allocate_length(output_word, output, 5);
            allocate(success, 34, 0);

            if constexpr (stage == GenerationStage::constraints) {
                const TYPE child_id = state.call_id(0);
                const TYPE input_size = limb_base * input_word[14] + input_word[15];
                const TYPE output_size = limb_base * output_word[14] + output_word[15];
                lookup({TYPE(1), child_id, input_size, state.gas(0), output_size, state.gas_next(), success},
                       "zkevm_identity_calls");

                using rw_table = rw_256_table<FieldType, stage>;
                const auto require_header = [&](call_context_field field, TYPE value) {
                    lookup(rw_table::call_context_read_only_one_chunk_lookup(child_id, std::size_t(field), value),
                           "zkevm_rw_256");
                };
                require_header(call_context_field::call_context_address, TYPE(4));
                require_header(call_context_field::call_context_value, TYPE(0));
                lookup(rw_table::call_context_read_only_16_bit_lookup(
                           child_id, std::size_t(call_context_field::calldata_size), input_word),
                       "zkevm_rw_256");
                lookup(rw_table::call_context_read_only_16_bit_lookup(
                           child_id, std::size_t(call_context_field::returndata_size), output_word),
                       "zkevm_rw_256");
                require_header(call_context_field::call_status, success);

                constrain(state.opcode_next() - opcode_to_number(zkevm_opcode::end_call));
                constrain(state.call_id_next() - child_id);
                constrain(state.bytecode_id(0));
                constrain(state.bytecode_id_next() - state.bytecode_id(0));
                constrain(state.pc(0));
                constrain(state.pc_next() - state.pc(0));
                constrain(state.stack_size(0));
                constrain(state.stack_size_next() - state.stack_size(0));
                constrain(state.memory_size(0));
                constrain(state.memory_size_next() - state.memory_size(0));
                constrain(state.rw_counter(0) - child_id - call_context_readonly_field_amount - input_size);
                constrain(state.rw_counter_next() - state.rw_counter(0) - output_size);
            }
        }
    };

    template<typename FieldType>
    class zkevm_identity_precompile_operation : public opcode_abstract<FieldType> {
    public:
        std::size_t rows_amount() override {
            return 1;
        }

        void fill_context(typename generic_component<FieldType, GenerationStage::assignment>::context_type &context,
                          const opcode_input_type<FieldType, GenerationStage::assignment> &current_state) override {
            zkevm_identity_precompile_bbf<FieldType, GenerationStage::assignment> opcode(context, current_state);
        }

        void fill_context(typename generic_component<FieldType, GenerationStage::constraints>::context_type &context,
                          const opcode_input_type<FieldType, GenerationStage::constraints> &current_state) override {
            zkevm_identity_precompile_bbf<FieldType, GenerationStage::constraints> opcode(context, current_state);
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_small_field
