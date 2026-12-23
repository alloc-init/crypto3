#pragma once

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <stdexcept>

#include <nil/blueprint/zkevm_bbf/input_generators/basic_evm.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/abstract_opcode.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/rw_256.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename FieldType, GenerationStage stage>
    class zkevm_clz_bbf : generic_component<FieldType, stage> {
        using typename generic_component<FieldType, stage>::context_type;
        using typename generic_component<FieldType, stage>::TYPE;
        using generic_component<FieldType, stage>::allocate;
        using generic_component<FieldType, stage>::constrain;
        using generic_component<FieldType, stage>::lookup;

    public:
        zkevm_clz_bbf(context_type &context, const opcode_input_type<FieldType, stage> &state) :
            generic_component<FieldType, stage>(context, false) {
            constexpr std::size_t limb_bits = 16;
            constexpr std::size_t limb_base = 1 << limb_bits;
            constexpr std::size_t gas_cost = 5;
            constexpr std::size_t max_gas_high = (MAX_ZKEVM_GAS_BOUND - 1) / limb_base;
            static_assert(FieldType::modulus > MAX_ZKEVM_GAS_BOUND + gas_cost);

            std::array<TYPE, 16> limbs {}, prefix_zero {};
            TYPE bit_count, top_bit, remainder, slack, gas_low, gas_high;
            if constexpr (stage == GenerationStage::assignment) {
                const auto gas = state.gas();
                if (gas < gas_cost || gas >= MAX_ZKEVM_GAS_BOUND || state.stack_size() == 0 ||
                    state.stack_size() > 1024) {
                    throw std::out_of_range("CLZ requires a stack item and at least five gas within the zkEVM bounds");
                }

                const auto input = w_to_16(state.stack_top());
                bool zero_prefix = true;
                for (std::size_t i = 0; i < limbs.size(); ++i) {
                    const auto limb = std::uint16_t(input[i]);
                    limbs[i] = limb;
                    if (zero_prefix && limb != 0) {
                        const auto count = std::countl_zero(limb);
                        const auto power = std::size_t(1) << (limb_bits - 1 - count);
                        bit_count = count;
                        top_bit = power;
                        remainder = limb - power;
                        slack = power - 1 - (limb - power);
                        zero_prefix = false;
                    }
                    prefix_zero[i] = zero_prefix;
                }

                const auto remaining_gas = gas - gas_cost;
                gas_low = remaining_gas % limb_base;
                gas_high = remaining_gas / limb_base;
            }

            TYPE first_nonzero_limb;
            TYPE zero_limb_count;
            TYPE previous_prefix = 1;
            for (std::size_t i = 0; i < limbs.size(); ++i) {
                // The zkEVM range-checks the first sixteen columns as 16-bit integers.
                allocate(limbs[i], i, 0);
                allocate(prefix_zero[i], i + limbs.size(), 0);
                constrain(prefix_zero[i] * (1 - prefix_zero[i]));
                constrain(prefix_zero[i] * limbs[i]);
                if (i != 0) {
                    constrain(prefix_zero[i] * (1 - previous_prefix));
                }
                first_nonzero_limb += (previous_prefix - prefix_zero[i]) * limbs[i];
                zero_limb_count += prefix_zero[i];
                previous_prefix = prefix_zero[i];
            }

            allocate(bit_count, 32, 0);
            allocate(top_bit, 33, 0);
            allocate(remainder, 34, 0);
            allocate(slack, 35, 0);
            allocate(gas_low, 36, 0);
            allocate(gas_high, 37, 0);

            const TYPE nonzero = 1 - prefix_zero.back();
            // A nonzero limb is in [top_bit, 2*top_bit). The zero word uses the disabled table row.
            constrain(first_nonzero_limb - top_bit - remainder);
            constrain(remainder + slack + nonzero - top_bit);

            if constexpr (stage == GenerationStage::constraints) {
                lookup({nonzero, bit_count, top_bit}, "zkevm_clz_16/full");
                lookup(remainder, "chunk_16_bits/full");
                lookup(slack, "chunk_16_bits/full");
                lookup(gas_low, "chunk_16_bits/full");
                lookup(gas_high, "chunk_16_bits/full");
                lookup(max_gas_high - gas_high, "chunk_16_bits/full");

                const TYPE slot = state.stack_size(0) - 1;
                lookup(slot, "chunk_16_bits/full");
                lookup(1023 - slot, "chunk_16_bits/full");
                constrain(state.gas_next() - gas_low - gas_high * limb_base);
                constrain(state.gas(0) - state.gas_next() - gas_cost);
                constrain(state.pc_next() - state.pc(0) - 1);
                constrain(state.stack_size_next() - state.stack_size(0));
                constrain(state.memory_size_next() - state.memory_size(0));
                constrain(state.rw_counter_next() - state.rw_counter(0) - 2);
                constrain(state.call_id_next() - state.call_id(0));
                constrain(state.bytecode_id_next() - state.bytecode_id(0));

                const TYPE result = limb_bits * zero_limb_count + bit_count;
                using RW256Table = rw_256_table<FieldType, stage>;
                lookup(RW256Table::stack_16_bit_lookup(state.call_id(0), slot, state.rw_counter(0), TYPE(0), limbs),
                       "zkevm_rw_256");
                lookup(RW256Table::stack_one_chunk_lookup(state.call_id(0), slot, state.rw_counter(0) + 1, TYPE(1),
                                                          result),
                       "zkevm_rw_256");
            }
        }
    };

    template<typename FieldType>
    class zkevm_clz_operation : public opcode_abstract<FieldType> {
    public:
        std::size_t rows_amount() override {
            return 1;
        }

        void fill_context(typename generic_component<FieldType, GenerationStage::assignment>::context_type &context,
                          const opcode_input_type<FieldType, GenerationStage::assignment> &current_state) override {
            zkevm_clz_bbf<FieldType, GenerationStage::assignment> opcode(context, current_state);
        }

        void fill_context(typename generic_component<FieldType, GenerationStage::constraints>::context_type &context,
                          const opcode_input_type<FieldType, GenerationStage::constraints> &current_state) override {
            zkevm_clz_bbf<FieldType, GenerationStage::constraints> opcode(context, current_state);
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_small_field
