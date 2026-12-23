#pragma once

#include <algorithm>
#include <vector>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/abstract_opcode.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename Field>
    class zkevm_block_hash_operation : public opcode_abstract<Field> {
        template<GenerationStage stage>
        static void fill(context<Field, stage> &ctx, const opcode_input_type<Field, stage> &state) {
            using value = typename generic_component<Field, stage>::TYPE;
            std::vector<value> height(16), hash(16);
            if constexpr (stage == GenerationStage::assignment) {
                const auto a = w_to_16(state.stack_top()), b = w_to_16(state.additional_input());
                std::copy(a.begin(), a.end(), height.begin());
                std::copy(b.begin(), b.end(), hash.begin());
            }
            for (std::size_t j = 0; j < 16; ++j) {
                ctx.allocate(height[j], j, 0, column_type::witness);
                ctx.allocate(hash[j], 16 + j, 0, column_type::witness);
            }
            if constexpr (stage == GenerationStage::constraints) {
                const auto slot = state.stack_size(0) - 1;
                std::vector<value> lower {slot}, upper {1023 - slot};
                ctx.lookup(lower, "chunk_16_bits/full");
                ctx.lookup(upper, "chunk_16_bits/full");
                ctx.constrain(state.pc_next() - state.pc(0) - 1, "BLOCKHASH advances the program counter");
                ctx.constrain(state.gas(0) - state.gas_next() - 20, "BLOCKHASH costs 20 gas");
                ctx.constrain(state.stack_size_next() - state.stack_size(0), "BLOCKHASH preserves stack size");
                ctx.constrain(state.memory_size_next() - state.memory_size(0), "BLOCKHASH preserves memory size");
                ctx.constrain(state.rw_counter_next() - state.rw_counter(0) - 2,
                              "BLOCKHASH reads and writes one stack slot");
                ctx.constrain(state.call_id_next() - state.call_id(0), "BLOCKHASH preserves the call frame");
                ctx.constrain(state.bytecode_id_next() - state.bytecode_id(0),
                              "BLOCKHASH continues the executing code");
                using rw = rw_256_table<Field, stage>;
                auto read = rw::stack_16_bit_lookup(state.call_id(0), slot, state.rw_counter(0), value(0), height);
                auto write = rw::stack_16_bit_lookup(state.call_id(0), slot, state.rw_counter(0) + 1, value(1), hash);
                ctx.lookup(read, "zkevm_rw_256");
                ctx.lookup(write, "zkevm_rw_256");
                std::vector<value> record {value(1)};
                record.insert(record.end(), height.begin(), height.end());
                record.insert(record.end(), hash.begin(), hash.end());
                ctx.lookup(record, "zkevm_block_hashes");
            }
        }

    public:
        std::size_t rows_amount() override {
            return 1;
        }
        void fill_context(context<Field, GenerationStage::assignment> &ctx,
                          const opcode_input_type<Field, GenerationStage::assignment> &state) override {
            fill(ctx, state);
        }
        void fill_context(context<Field, GenerationStage::constraints> &ctx,
                          const opcode_input_type<Field, GenerationStage::constraints> &state) override {
            fill(ctx, state);
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_small_field
