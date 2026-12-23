#pragma once

#include <cstddef>
#include <stdexcept>
#include <nil/blueprint/zkevm_bbf/small_field/circuits/zkevm.hpp>

namespace nil::blueprint::bbf::zkevm_common {
    // One authenticated root calling itself or the identity precompile. CALL has
    // seven operands and zero value. The selected child uses the pure opcode set.
    struct authenticated_call_profile {
        evm_execution_protocol protocol = evm_execution_protocol::ethereum_paris;
        zkevm_opcode opcode = zkevm_opcode::STATICCALL;
        std::size_t execution_rows = 128, bytecode_rows = 128, rw_rows = 256;
        std::size_t copy_rows = 16, identity_calls = 1, identity_input_bytes = 1;
        std::size_t keccak_blocks = 1, code_count = 2, input_bytes = 0, return_bytes = 0;
        std::size_t copy_events = 6, state_rows = 96, rw_byte_instances = 1, rw_word_instances = 1;

        template<class F>
        decltype(auto) with_shape(F &&f) const {
            if (opcode != zkevm_opcode::CALL && opcode != zkevm_opcode::STATICCALL)
                throw std::invalid_argument("An authenticated direct call requires CALL or STATICCALL");
            if (protocol != evm_execution_protocol::ethereum_paris && protocol != evm_execution_protocol::nil_evmpp)
                throw std::invalid_argument("Unsupported direct call execution protocol");
            if (!keccak_blocks || !code_count || !rw_rows || !rw_byte_instances || !rw_word_instances)
                throw std::invalid_argument("Authenticated calls require bytecode, Keccak and read/write capacity");
            zkevm_small_field::call_frame_limits frames {};
            frames.frames = 1;
            frames.copy_rows = copy_rows;
            frames.identity_calls = identity_calls;
            frames.identity_input_size = identity_input_bytes;
            frames.static_calls = protocol;
            frames.static_input_bytes = input_bytes;
            frames.static_return_bytes = return_bytes;
            frames.direct_opcode = opcode;
            return f(execution_rows, copy_events, rw_byte_instances, rw_word_instances, std::size_t(0), bytecode_rows,
                     state_rows, keccak_blocks, code_count, std::size_t(0), rw_rows, frames);
        }
    };

    // Both fields prove the same bounded limb execution, authenticated bytecode,
    // read/write chronology, frame linkage, copy events and public result in one circuit.
    template<typename Field, GenerationStage Stage>
    class authenticated_call_executor : public generic_component<Field, Stage> {
        using base = generic_component<Field, Stage>;
        using execution = zkevm_small_field::zkevm_with_authenticated_bytecode<Field, Stage>;

    public:
        using typename base::context_type;
        using typename base::table_params;
        using input_type = typename execution::input_type;
        static constexpr bool reproducible_setup = true;

        static table_params get_minimal_requirements(const authenticated_call_profile &profile) {
            return profile.with_shape([](auto... shape) { return execution::get_minimal_requirements(shape...); });
        }
        static void allocate_public_inputs(context_type &ctx, input_type &input,
                                           const authenticated_call_profile &profile) {
            profile.with_shape([&](auto... shape) { execution::allocate_public_inputs(ctx, input, shape...); });
        }
        authenticated_call_executor(context_type &ctx, const input_type &input,
                                    const authenticated_call_profile &profile) : base(ctx, false) {
            profile.with_shape([&](auto... shape) { execution component(ctx, input, shape...); });
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_common
