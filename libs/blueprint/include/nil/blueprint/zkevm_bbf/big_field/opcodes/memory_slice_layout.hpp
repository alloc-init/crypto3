#pragma once

#include <nil/blueprint/zkevm_bbf/opcodes/memory_slice.hpp>
#include <nil/blueprint/zkevm_bbf/opcodes/memory_access.hpp>

#include <nil/blueprint/zkevm_bbf/big_field/opcodes/abstract_opcode.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/stack_word_lookup.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/subcomponents/memory_cost.hpp>

namespace nil {
    namespace blueprint {
        namespace bbf {
            namespace zkevm_big_field {
                template<typename Field, GenerationStage Stage>
                struct memory_slice_layout : stack_word_lookup<Field, Stage> {
                    using state_view = zkevm_state_vars<Field>;
                    using base = generic_component<Field, Stage>;
                    using TYPE = typename base::TYPE;
                    using context_type = typename base::context_type;

                    static std::size_t memory_size(const zkevm_state &state) {
                        return state.memory_size();
                    }

                    static auto range_context(context_type &ctx) {
                        // Column 35 carries the inverse. The U16 columns cannot hold this witness.
                        return ctx.subcontext({32, 33, 34, 35, 36, 37, 38}, 1, 1);
                    }

                    template<bool NeedLengthWords, typename Range>
                    static zkevm_common::slice_expansion<TYPE> expand(context_type &ctx, const TYPE &current,
                                                                      const Range &slice) {
                        const TYPE end = slice.memory_offset + slice.length;
                        TYPE next, grows;
                        if constexpr (Stage == GenerationStage::assignment) {
                            next = std::max(current, end);
                            grows = end > current;
                        }
                        ctx.allocate(next, 39, 1, column_type::witness);
                        ctx.allocate(grows, 40, 1, column_type::witness);
                        zkevm_common::constrain_bounded_memory_max(ctx, current, end, next, grows, 1, 16);
                        TYPE length_words{};
                        if constexpr (NeedLengthWords) {
                            auto words_context = ctx.subcontext({34, 35, 36}, 0, 1);
                            const word_size<Field, Stage> words(words_context, slice.length);
                            length_words = words.size;
                        }
                        const auto [cost, growth] =
                                zkevm_common::memory_expansion_from_bytes<memory_cost<Field,
                                    Stage>>(ctx, current, next);
                        return {next, length_words, cost};
                    }

                    static void allocate_cost(base &c, TYPE &cost) {
                        c.allocate(cost, 41, 1);
                    }

                    template<typename Range>
                    static void hash_lookup(base &c, const Range &slice, const TYPE &call, const TYPE &rw,
                                            const std::array<TYPE, 16> &digest) {
                        const TYPE enable = slice.has_data;
                        const auto [hi, lo] = chunks16_to_chunks128(std::vector<TYPE>(digest.begin(), digest.end()));
                        c.lookup({
                                     enable, TYPE(0), enable * TYPE(copy_op_to_num(copy_operand_type::memory)), TYPE(0),
                                     enable * call,
                                     enable * slice.memory_offset, enable * (rw + 2), slice.length
                                 },
                                 "zkevm_copy");
                        c.lookup({
                                     enable, enable, enable * TYPE(copy_op_to_num(copy_operand_type::keccak)),
                                     enable * hi,
                                     enable * lo, TYPE(0), TYPE(0), slice.length
                                 },
                                 "zkevm_copy");
                    }

                    template<typename Input, typename Range>
                    static void log_lookup(base &c, const Input &state, const Range &, std::size_t topics) {
                        for (std::size_t i = 0; i < topics; ++i) {
                            TYPE hi, lo;
                            if constexpr (Stage == GenerationStage::assignment) {
                                hi = w_hi<Field>(state.stack_top(2 + i));
                                lo = w_lo<Field>(state.stack_top(2 + i));
                            }
                            // Packed 128-bit topic halves use the unrestricted area of the first row.
                            c.allocate(hi, 34 + 2 * i, 0);
                            c.allocate(lo, 35 + 2 * i, 0);
                            if constexpr (Stage == GenerationStage::constraints)
                                c.lookup(rw_table<Field, Stage>::stack_lookup(
                                             state.call_id(1), state.stack_size(1) - 3 - i,
                                             state.rw_counter(1) + 2 + i, TYPE(0), hi, lo),
                                         "zkevm_rw");
                        }
                    }
                };
            }
        }
    }
} // namespace nil::blueprint::bbf::zkevm_big_field
