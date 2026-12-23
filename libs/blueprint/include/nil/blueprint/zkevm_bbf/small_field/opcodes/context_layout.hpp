#pragma once

#include <nil/blueprint/zkevm_bbf/opcodes/context_word.hpp>
#include <nil/blueprint/zkevm_bbf/opcodes/workspace.hpp>
#include <nil/blueprint/zkevm_bbf/opcodes/one_row.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/abstract_opcode.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/stack_word_lookup.hpp>
#include <nil/blueprint/zkevm_bbf/input_generators/basic_evm.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename Field, GenerationStage Stage>
    struct context_word_layout : stack_word_lookup<Field, Stage> {
        using state_view = zkevm_state_vars<Field>;
        using typename stack_word_lookup<Field, Stage>::TYPE;
        static constexpr std::uint64_t gas_bound = MAX_ZKEVM_GAS_BOUND;
        static constexpr std::size_t u16_columns = opcode_workspace::u16_columns;

        static std::vector<TYPE> state_header_lookup(const TYPE &call_id, state_call_context_fields field,
                                                     const TYPE &high, const TYPE &low) {
            std::vector<TYPE> row {TYPE(1), TYPE(std::size_t(rw_operation_type::state_call_context)), call_id};
            row.resize(row.size() + 9);
            row.emplace_back(std::size_t(field));    // address
            row.resize(row.size() + 17);             // field type and storage key
            row.emplace_back(call_id + std::size_t(field));
            row.emplace_back(0);                     // is_write
            for (std::size_t i = 0; i < 3; ++i) {    // value, previous value and initial value
                row.resize(row.size() + 14);
                row.push_back(high);
                row.push_back(low);
            }
            return row;
        }

        static auto context_row(const TYPE &call, call_context_field source, const std::array<TYPE, 16> &value) {
            return rw_256_table<Field, Stage>::call_context_read_only_16_bit_lookup(call, std::size_t(source), value);
        }

        static auto context_scalar(const TYPE &call, call_context_field source, const TYPE &value) {
            return rw_256_table<Field, Stage>::call_context_read_only_one_chunk_lookup(call, std::size_t(source),
                                                                                       value);
        }

        template<typename Component, typename Input>
        static void bound_stop_pc(Component &component, const Input &state, const TYPE &size, const TYPE &past_end) {
            if constexpr (Stage == GenerationStage::constraints) {
                component.lookup(state.pc(0), "chunk_16_bits/full");
                component.lookup(size, "chunk_16_bits/full");
                component.lookup(past_end, "chunk_16_bits/full");
            }
        }

        template<typename Component>
        static void stop_bytecode(Component &component, const state_view &state, const TYPE &size,
                                  const TYPE &enabled) {
            const TYPE code = state.bytecode_id(0);
            component.lookup({TYPE(1), TYPE(0), size, TYPE(0), code}, "zkevm_bytecode");
            component.lookup({2 * enabled, enabled * state.pc(0), TYPE(0), enabled, enabled * code}, "zkevm_bytecode");
        }

        template<typename Component>
        static void preserve_code(Component &component, const state_view &state) {
            component.constrain(state.bytecode_id_next() - state.bytecode_id(0));
        }
    };

}    // namespace nil::blueprint::bbf::zkevm_small_field
