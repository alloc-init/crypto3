#pragma once

#include <algorithm>
#include <cstddef>
#include <numeric>
#include <vector>

#include <nil/blueprint/zkevm_bbf/small_field/circuits/bytecode.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/circuits/keccak.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename FieldType, GenerationStage stage>
    class bytecode_with_keccak : public generic_component<FieldType, stage> {
        using base = generic_component<FieldType, stage>;
        using typename base::context_type;
        using Bytecode = bytecode<FieldType, stage>;
        using Keccak = zkevm_keccak<FieldType, stage, true>;

    public:
        using typename base::table_params;
        using input_type = typename Bytecode::input_type;

        static table_params get_minimal_requirements(std::size_t max_bytecode_size, std::size_t max_keccak_blocks,
                                                     std::size_t max_bytecodes_amount) {
            const auto bytecode_params =
                Bytecode::get_constrained_keccak_requirements(max_bytecode_size, max_bytecodes_amount);
            const auto keccak_params = Keccak::get_minimal_requirements(max_keccak_blocks);
            return {.witnesses = bytecode_params.witnesses + keccak_params.witnesses,
                    .public_inputs = 1,
                    .constants = bytecode_params.constants + keccak_params.constants,
                    .rows = std::max(bytecode_params.rows, keccak_params.rows)};
        }

        static void allocate_public_inputs(context_type &context, input_type &input, std::size_t max_bytecode_size,
                                           std::size_t max_keccak_blocks, std::size_t max_bytecodes_amount) {
            Bytecode::allocate_public_inputs(context, input, max_bytecode_size, max_keccak_blocks,
                                             max_bytecodes_amount);
        }

        bytecode_with_keccak(context_type &context, const input_type &input, std::size_t max_bytecode_size,
                             std::size_t max_keccak_blocks, std::size_t max_bytecodes_amount) : base(context, false) {
            const auto bytecode_params =
                Bytecode::get_constrained_keccak_requirements(max_bytecode_size, max_bytecodes_amount);
            const auto keccak_params = Keccak::get_minimal_requirements(max_keccak_blocks);

            std::vector<std::size_t> bytecode_columns(bytecode_params.witnesses);
            std::iota(bytecode_columns.begin(), bytecode_columns.end(), std::size_t {0});
            auto bytecode_context = context.subcontext(bytecode_columns, 0, bytecode_params.rows);
            Bytecode bytecode_circuit(bytecode_context, input, max_bytecode_size, max_keccak_blocks,
                                      max_bytecodes_amount, Bytecode::hash_source::constrained_keccak);

            std::vector<std::size_t> keccak_columns(keccak_params.witnesses);
            std::iota(keccak_columns.begin(), keccak_columns.end(), bytecode_params.witnesses);
            auto keccak_context = context.subcontext(keccak_columns, 0, keccak_params.rows);
            Keccak keccak_circuit(keccak_context, {input.rlc_challenge, input.keccak_buffers}, max_keccak_blocks);
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_small_field
