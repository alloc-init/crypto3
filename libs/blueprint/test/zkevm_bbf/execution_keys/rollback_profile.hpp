#pragma once

#include <nil/blueprint/bbf/circuit_builder.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/circuits/zkevm.hpp>
#include "profile_inputs.hpp"

namespace execution_key_test {
    // The failed second write targets a fresh cold slot in both frames.
    inline void append_storage_writes(zkevm_opcode_tester &code) {
        code.push_opcode(zkevm_opcode::PUSH1, 1);
        code.push_opcode(zkevm_opcode::PUSH0);
        code.push_opcode(zkevm_opcode::SSTORE);
        code.push_opcode(zkevm_opcode::PUSH1, 2);
        code.push_opcode(zkevm_opcode::PUSH1, 1);
        code.push_opcode(zkevm_opcode::SSTORE);
        code.push_opcode(zkevm_opcode::STOP);
    }

    class rollback_loader : public opcode_tester_block_loader {
        static constexpr size child_address = 0x200;

        static zkevm_opcode_tester parent_program() {
            zkevm_opcode_tester code;
            for (size i = 0; i < 5; ++i)
                code.push_opcode(zkevm_opcode::PUSH0);
            code.push_opcode(zkevm_opcode::PUSH2, child_address);
            code.push_opcode(zkevm_opcode::PUSH2, 30000);
            code.push_opcode(zkevm_opcode::CALL);
            append_storage_writes(code);
            return code;
        }

    public:
        rollback_loader() : opcode_tester_block_loader(parent_program(), 79000) {
        }

        std::tuple<zkevm_transaction, std::map<nil::blueprint::zkevm_word_type, zkevm_account>,
                   std::set<nil::blueprint::zkevm_word_type>>
            load_transaction(size index) override {
            auto [tx, accounts, existing] = opcode_tester_block_loader::load_transaction(index);
            zkevm_opcode_tester child;
            append_storage_writes(child);
            auto &account = accounts[child_address];
            account.address = child_address;
            account.bytecode = child.get_bytecode();
            account.code_hash = zkevm_keccak_hash(account.bytecode);
            existing.insert(child_address);
            return {tx, std::move(accounts), std::move(existing)};
        }
    };

    template<class Input>
    Input rollback_input(size challenge) {
        rollback_loader loader;
        zkevm_basic_input_generator trace(&loader, calldata_copy_offsets::native, exceptional_rollback::modified_state);
        auto input = execution_input<Input>(trace, challenge);
        input.timeline = trace.timeline();
        input.call_state_data = trace.call_state_data();
        const std::array expected {zkevm_opcode::end_call, zkevm_opcode::end_transaction};
        // The parent also tracks the four observed keys propagated by the reverted child.
        const std::array<size, 2> rollback_counts {4, 8};
        // Both stores need 22100 gas. The first store and its pushes cost 22111 per frame.
        const std::array<size, 2> remaining_gas {30000 - 22111, 79000 - 21000 - 16 - 2600 - 30000 - 22111};
        size faults = 0;
        for (auto it = input.zkevm_states.begin(); it != input.zkevm_states.end(); ++it) {
            if (it->opcode() != opcode_to_number(zkevm_opcode::error_sstore))
                continue;
            auto end = std::next(it);
            if (faults == expected.size() || end == input.zkevm_states.end() ||
                end->opcode() != opcode_to_number(expected[faults]) || end->gas() != 0 ||
                it->gas() != remaining_gas[faults] || it->modified_items_amount() != rollback_counts[faults] ||
                end->rw_counter() != it->rw_counter() + 4 + it->modified_items_amount()) {
                throw std::runtime_error("Unexpected SSTORE exceptional halt in rollback key reference");
            }
            const bool restored = std::ranges::any_of(input.state_operations, [&](const auto &row) {
                return row.op == rw_operation_type::state && row.id == it->call_id() && row.storage_key == 0 &&
                       row.is_original && row.is_write && row.rw_counter >= it->rw_counter() + 4 &&
                       row.rw_counter < end->rw_counter() && row.previous_value == 1 && row.value == 0;
            });
            if (!restored)
                throw std::runtime_error("Missing reverted storage write in rollback key reference");
            ++faults;
        }
        if (faults != expected.size())
            throw std::runtime_error("Missing child or root SSTORE exceptional halt");
        return input;
    }

    template<class Field, class ProofField, class Callback>
    void with_rollback_circuit(const shape &s, Callback &&fn) {
        using limits = zkevm_small_field::call_frame_limits;
        using input = typename zkevm_small_field::zkevm<Field, GenerationStage::assignment>::input_type;
        circuit_builder<Field, zkevm_small_field::zkevm, size, size, size, size, size, size, size, size, size, limits>
            builder(s.execution_rows, 16, 3, 2, 0, s.bytecode_rows, 128, 0, 256,
                    {.frames = 1, .prove_state_rollback = true});
        fn(builder, rollback_input<input>, [](size challenge) {
            using value = typename ProofField::value_type;
            return std::vector<std::vector<value>> {{value(challenge)}};
        });
    }
}    // namespace execution_key_test
