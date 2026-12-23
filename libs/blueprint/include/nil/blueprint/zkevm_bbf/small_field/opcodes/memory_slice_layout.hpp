#pragma once

#include <nil/blueprint/zkevm_bbf/opcodes/memory_slice.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/abstract_opcode.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/stack_word_lookup.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/circuits/keccak.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/memory_expansion.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename Field, GenerationStage Stage>
    struct memory_slice_layout : stack_word_lookup<Field, Stage> {
        using state_view = zkevm_state_vars<Field>;
        using base = generic_component<Field, Stage>;
        using TYPE = typename base::TYPE;
        using context_type = typename base::context_type;

        static std::size_t memory_size(const zkevm_state &state) {
            return (state.memory_size() + 31) / 32;
        }

        static auto range_context(context_type &ctx) {
            return ctx.subcontext({16, 17, 18, 19, 20, 21, 22}, 1, 1);
        }

        template<bool NeedLengthWords, typename Range>
        static zkevm_common::slice_expansion<TYPE> expand(context_type &ctx, const TYPE &current, const Range &slice) {
            auto sub = ctx.subcontext({23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38,
                                       39, 40, 41, 42, 43, 44, 45, 46, 49, 50, 51, 52, 53, 54, 55},
                                      1, 1);
            const memory_expansion<Field, Stage> expansion(sub, current, slice.memory_offset + slice.length,
                                                           slice.length);
            return {expansion.next_words, expansion.length_words, expansion.cost};
        }

        static void allocate_cost(base &c, TYPE &cost) {
            c.allocate(cost, 56, 1);
        }

        template<typename Range>
        static void hash_lookup(base &c, const Range &slice, const TYPE &call, const TYPE &rw,
                                const std::array<TYPE, 16> &digest) {
            using keccak = zkevm_keccak<Field, Stage, false, true>;
            c.lookup(
                keccak::memory_hash_lookup(slice.has_data, call, slice.memory_offset, rw + 2, slice.length, digest),
                "zkevm_keccak_memory");
        }

        template<typename Input, typename Range>
        static void log_lookup(base &c, const Input &state, const Range &slice, std::size_t topics) {
            if constexpr (Stage == GenerationStage::constraints)
                c.lookup({TYPE(1), state.call_id(1), state.rw_counter(1), state.stack_size(1), slice.memory_offset,
                          slice.length, TYPE(topics)},
                         "zkevm_receipt_logs");
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_small_field
