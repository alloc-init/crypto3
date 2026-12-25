#pragma once

#include <nil/blueprint/zkevm_bbf/opcodes/context_word.hpp>
#include <nil/blueprint/zkevm_bbf/opcodes/workspace.hpp>
#include <nil/blueprint/zkevm_bbf/opcodes/one_row.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/abstract_opcode.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/stack_word_lookup.hpp>

namespace nil {
    namespace blueprint {
        namespace bbf {
            namespace zkevm_big_field {
                template<typename Field, GenerationStage Stage>
                struct context_word_layout : stack_word_lookup<Field, Stage> {
                    using state_view = zkevm_state_vars<Field>;
                    using typename stack_word_lookup<Field, Stage>::TYPE;
                    static constexpr std::uint64_t gas_bound = std::uint64_t{1} << 32;
                    static constexpr std::size_t u16_columns = opcode_workspace::u16_columns;

                    static std::vector<TYPE> state_header_lookup(const TYPE &call, state_call_context_fields field,
                                                                 const TYPE &high, const TYPE &low) {
                        const TYPE value = 65536 * high + low;
                        return {
                            TYPE(1), TYPE(std::size_t(rw_operation_type::state_call_context)),
                            call, TYPE(std::size_t(field)),
                            TYPE(0), TYPE(0),
                            TYPE(0), call + std::size_t(field),
                            TYPE(0), TYPE(0),
                            value, TYPE(0),
                            value, TYPE(0),
                            value
                        };
                    }

                    static auto context_row(const TYPE &call, call_context_field source,
                                            const std::array<TYPE, 16> &value) {
                        const auto [high, low] = chunks16_to_chunks128(std::vector<TYPE>(value.begin(), value.end()));
                        return rw_table<Field, Stage>::call_context_lookup(call, std::size_t(source), high, low);
                    }

                    static auto context_scalar(const TYPE &call, call_context_field source, const TYPE &value) {
                        return rw_table<Field, Stage>::call_context_lookup(call, std::size_t(source), TYPE(0), value);
                    }

                    template<typename Component, typename Input>
                    static void bound_stop_pc(Component &component, const Input &state, const TYPE &size,
                                              const TYPE &past_end) {
                        // The packed executor also accepts PCs above the BabyBear U16 capacity.
                        std::array<TYPE, 3> low{}, high{};
                        if constexpr (Stage == GenerationStage::assignment) {
                            const auto pc = state.pc(), length = state.bytecode_size();
                            const std::array<std::size_t, 3> values = {pc, length, pc < length ? 0 : pc - length};
                            for (std::size_t i = 0; i < values.size(); ++i) {
                                low[i] = values[i] % 65536;
                                high[i] = values[i] / 65536;
                            }
                        }
                        for (std::size_t i = 0; i < low.size(); ++i) {
                            component.allocate(low[i], 2 * i, 0);
                            component.allocate(high[i], 2 * i + 1, 0);
                        }
                        if constexpr (Stage == GenerationStage::constraints) {
                            const std::array<TYPE, 3> values = {state.pc(0), size, past_end};
                            for (std::size_t i = 0; i < values.size(); ++i)
                                component.constrain(values[i] - low[i] - 65536 * high[i]);
                        }
                    }

                    template<typename Component>
                    static void stop_bytecode(Component &component, const state_view &state, const TYPE &size,
                                              const TYPE &enabled) {
                        const TYPE high = state.bytecode_hash_hi(0), low = state.bytecode_hash_lo(0);
                        component.lookup({TYPE(0), TYPE(0), size, TYPE(0), high, low}, "zkevm_bytecode");
                        component.lookup({
                                             enabled, enabled * state.pc(0), TYPE(0), enabled, enabled * high,
                                             enabled * low
                                         },
                                         "zkevm_bytecode");
                    }

                    template<typename Component>
                    static void preserve_code(Component &component, const state_view &state) {
                        component.constrain(state.bytecode_hash_hi_next() - state.bytecode_hash_hi(0));
                        component.constrain(state.bytecode_hash_lo_next() - state.bytecode_hash_lo(0));
                    }
                };
            }
        }
    }
} // namespace nil::blueprint::bbf::zkevm_big_field
