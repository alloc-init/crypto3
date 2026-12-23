#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <vector>

#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/last_return_data.hpp>
#include <nil/blueprint/zkevm_bbf/types/state_operation.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename FieldType, GenerationStage stage>
    class zkevm_error_returndata_bbf : public generic_component<FieldType, stage> {
        using base = generic_component<FieldType, stage>;
        using base::allocate;
        using base::constrain;
        using base::lookup;
        using typename base::context_type;

        static constexpr std::size_t limb_base = 1u << 16;
        static constexpr std::size_t counter_high_limit = 511;
        static_assert(FieldType::modulus > 2 * (counter_high_limit + 1) * limb_base + 4);

    public:
        using typename base::TYPE;

        zkevm_error_returndata_bbf(context_type &context, const opcode_input_type<FieldType, stage> &state) :
            base(context, false) {
            std::array<std::array<TYPE, 16>, 3> operands {};
            TYPE call_id {}, rw_before {};
            if constexpr (stage == GenerationStage::assignment) {
                if (state.stack_size() < operands.size()) {
                    throw std::invalid_argument("RETURNDATACOPY bounds halt requires three stack items");
                }
                call_id = state.call_id();
                rw_before = state.rw_counter();
                for (std::size_t i = 0; i < operands.size(); ++i) {
                    const auto limbs = w_to_16(state.stack_top(i));
                    for (std::size_t j = 0; j < limbs.size(); ++j) {
                        operands[i][j] = limbs[j];
                    }
                }
            } else {
                call_id = state.call_id(1);
                rw_before = state.rw_counter(1);
            }
            for (std::size_t i = 0; i < operands.size(); ++i) {
                for (std::size_t j = 0; j < operands[i].size(); ++j) {
                    allocate(operands[i][j], i * operands[i].size() + j, 0);
                    lookup(operands[i][j], "chunk_16_bits/full");
                }
            }

            auto buffer_context = context.subcontext({0, 1, 2, 3, 4, 5}, 1, 1);
            const last_return_data<FieldType, stage> buffer(buffer_context, state, call_id, rw_before + 3);
            check_source_bounds(buffer.size_word, operands[1], operands[2]);

            TYPE depth_from_root {}, depth_inverse {}, is_nested {}, count_inverse {}, has_rollback {};
            std::array<TYPE, 2> count_chunks {}, last_rollback_chunks {};
            if constexpr (stage == GenerationStage::assignment) {
                depth_from_root = TYPE(state.depth()) - 2;
                is_nested = !depth_from_root.is_zero();
                depth_inverse = depth_from_root.is_zero() ? TYPE(0) : depth_from_root.inversed();

                const auto count = state.modified_items_amount();
                const auto last = count == 0 ? 0 : state.rw_counter() + 3 + count;
                count_chunks = {TYPE(count % limb_base), TYPE(count / limb_base)};
                last_rollback_chunks = {TYPE(last % limb_base), TYPE(last / limb_base)};
                has_rollback = count != 0;
                count_inverse = count == 0 ? TYPE(0) : TYPE(count).inversed();
            }
            allocate(depth_from_root, 11, 1);
            allocate(depth_inverse, 12, 1);
            allocate(is_nested, 13, 1);
            allocate(count_inverse, 14, 1);
            allocate(has_rollback, 15, 1);
            for (std::size_t i = 0; i < count_chunks.size(); ++i) {
                allocate(count_chunks[i], 16 + i, 1);
                allocate(last_rollback_chunks[i], 18 + i, 1);
                lookup(count_chunks[i], "chunk_16_bits/full");
                lookup(last_rollback_chunks[i], "chunk_16_bits/full");
            }
            lookup(depth_from_root, "chunk_16_bits/full");
            lookup(TYPE(1023) - depth_from_root, "chunk_16_bits/full");
            lookup(TYPE(counter_high_limit) - count_chunks[1], "chunk_16_bits/full");
            lookup(TYPE(counter_high_limit) - last_rollback_chunks[1], "chunk_16_bits/full");

            const TYPE count = count_chunks[0] + limb_base * count_chunks[1];
            const TYPE last = last_rollback_chunks[0] + limb_base * last_rollback_chunks[1];
            constrain(depth_from_root * (1 - is_nested));
            constrain(depth_from_root * depth_inverse - is_nested);
            constrain(count * count_inverse - has_rollback);
            constrain(count * (1 - has_rollback));
            constrain(last - has_rollback * (rw_before + 3 + count));

            if constexpr (stage == GenerationStage::constraints) {
                using RW = rw_256_table<FieldType, stage>;
                const TYPE stack_size = state.stack_size(1);
                const TYPE bytecode_id = state.bytecode_id(1);
                const TYPE pc = state.pc(1);
                lookup(stack_size - 3, "chunk_16_bits/full");
                lookup(TYPE(1024) - stack_size, "chunk_16_bits/full");
                for (std::size_t i = 0; i < operands.size(); ++i) {
                    lookup(RW::stack_16_bit_lookup(call_id, stack_size - i - 1, rw_before + i, TYPE(0), operands[i]),
                           "zkevm_rw_256");
                }
                lookup({TYPE(2), pc, TYPE(opcode_to_number(zkevm_opcode::RETURNDATACOPY)), TYPE(1), bytecode_id},
                       "zkevm_bytecode");
                lookup(RW::call_context_read_only_one_chunk_lookup(call_id, std::size_t(call_context_field::depth),
                                                                   depth_from_root + 2),
                       "zkevm_rw_256");
                for (auto field : {call_context_field::call_status, call_context_field::returndata_size}) {
                    lookup(RW::call_context_read_only_one_chunk_lookup(call_id, std::size_t(field), TYPE(0)),
                           "zkevm_rw_256");
                }
                lookup(state_header_lookup(call_id, state_call_context_fields::modified_items, count_chunks[1],
                                           count_chunks[0]),
                       "zkevm_state_opcode");
                lookup(state_header_lookup(call_id, state_call_context_fields::end_call_rw_id, last_rollback_chunks[1],
                                           last_rollback_chunks[0]),
                       "zkevm_state_opcode");
                lookup(state_header_lookup(call_id, state_call_context_fields::is_reverted, TYPE(0), TYPE(1)),
                       "zkevm_state_opcode");

                const TYPE end_tx = opcode_to_number(zkevm_opcode::end_transaction);
                const TYPE end_call = opcode_to_number(zkevm_opcode::end_call);
                constrain(state.opcode_next() - end_tx - is_nested * (end_call - end_tx));
                constrain(state.call_id_next() - call_id);
                constrain(state.bytecode_id_next() - bytecode_id);
                constrain(state.gas_next());
                constrain(state.rw_counter_next() - rw_before - 4 - count);
                constrain(state.pc_next() - is_nested * pc);
                constrain(state.stack_size_next() - is_nested * stack_size);
                constrain(state.memory_size_next() - is_nested * state.memory_size(1));
            }
        }

    private:
        void check_source_bounds(const std::array<TYPE, 16> &size_word, const std::array<TYPE, 16> &source,
                                 const std::array<TYPE, 16> &length) {
            std::array<TYPE, 2> differences {}, borrows {};
            if constexpr (stage == GenerationStage::assignment) {
                constexpr std::int64_t radix = limb_base;
                std::int64_t incoming = 0;
                for (std::size_t i = 0; i < differences.size(); ++i) {
                    const auto limb = 15 - i;
                    const auto difference = std::int64_t(size_word[limb].to_integral()) -
                                            std::int64_t(source[limb].to_integral()) -
                                            std::int64_t(length[limb].to_integral()) - incoming;
                    incoming = difference < 0 ? (-difference + radix - 1) / radix : 0;
                    differences[i] = difference + incoming * radix;
                    borrows[i] = incoming;
                }
            }
            for (std::size_t i = 0; i < differences.size(); ++i) {
                allocate(differences[i], 6 + i, 1);
                allocate(borrows[i], 8 + i, 1);
                lookup(differences[i], "chunk_16_bits/full");
                constrain(borrows[i] * (borrows[i] - 1) * (borrows[i] - 2));
            }
            constrain(size_word[15] - source[15] - length[15] + limb_base * borrows[0] - differences[0]);
            constrain(size_word[14] - source[14] - length[14] - borrows[0] + limb_base * borrows[1] - differences[1]);

            // A borrow from the two low limbs or a nonzero upper limb puts the range past the buffer.
            TYPE deficit = borrows[1];
            for (std::size_t i = 0; i < 14; ++i) {
                deficit += source[i] + length[i];
            }
            TYPE inverse {};
            if constexpr (stage == GenerationStage::assignment) {
                if (deficit.is_zero()) {
                    throw std::invalid_argument("RETURNDATACOPY bounds halt has an in-range source");
                }
                inverse = deficit.inversed();
            }
            allocate(inverse, 10, 1);
            constrain(deficit * inverse - 1);
        }

        static std::vector<TYPE> state_header_lookup(const TYPE &call_id, state_call_context_fields field,
                                                     const TYPE &high, const TYPE &low) {
            std::vector<TYPE> row {TYPE(1), TYPE(std::size_t(rw_operation_type::state_call_context)), call_id};
            row.resize(row.size() + 9);
            row.emplace_back(std::size_t(field));
            row.resize(row.size() + 17);
            row.emplace_back(call_id + std::size_t(field));
            row.emplace_back(0);
            for (std::size_t i = 0; i < 3; ++i) {
                row.resize(row.size() + 14);
                row.push_back(high);
                row.push_back(low);
            }
            return row;
        }
    };

    template<typename FieldType>
    class zkevm_error_returndata_operation : public opcode_abstract<FieldType> {
    public:
        std::size_t rows_amount() override {
            return 2;
        }

        void fill_context(context<FieldType, GenerationStage::assignment> &context,
                          const opcode_input_type<FieldType, GenerationStage::assignment> &state) override {
            zkevm_error_returndata_bbf<FieldType, GenerationStage::assignment> component(context, state);
        }

        void fill_context(context<FieldType, GenerationStage::constraints> &context,
                          const opcode_input_type<FieldType, GenerationStage::constraints> &state) override {
            zkevm_error_returndata_bbf<FieldType, GenerationStage::constraints> component(context, state);
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_small_field
