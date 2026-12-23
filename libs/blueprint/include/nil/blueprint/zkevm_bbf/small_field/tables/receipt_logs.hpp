#pragma once

#include <nil/blueprint/bbf/generic.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/rw_256.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/rw_8.hpp>
#include <nil/blueprint/zkevm_bbf/types/ethereum_receipt_logs.hpp>
#include <nil/blueprint/zkevm_bbf/types/zkevm_state.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename Field, GenerationStage stage>
    class receipt_logs : public generic_component<Field, stage> {
        using base = generic_component<Field, stage>;
        using typename base::context_type;
        using typename base::TYPE;

        TYPE cell(const TYPE &source, std::size_t column, std::size_t row) {
            TYPE copy {};
            if constexpr (stage == GenerationStage::assignment)
                copy = source;
            this->allocate(copy, column, row);
            this->copy_constrain(copy, source);
            return copy;
        }

        TYPE literal(std::size_t expected, std::size_t column, std::size_t row) {
            TYPE value {};
            if constexpr (stage == GenerationStage::assignment)
                value = expected;
            this->allocate(value, column, row);
            this->constrain(value - expected);
            return value;
        }

    public:
        static constexpr std::size_t columns = 35;
        static std::size_t rows(const std::vector<ethereum_receipt_log_shape> &shape) {
            std::size_t total = 1;
            for (const auto &log : shape)
                total += 2 + log.topics + log.data_bytes;
            return total;
        }

        using states_type =
            std::conditional_t<stage == GenerationStage::assignment, std::vector<zkevm_state>, std::monostate>;
        receipt_logs(context_type &ctx, const states_type &states, const TYPE &root,
                     const std::array<TYPE, 116> &storage, const std::vector<TYPE> &fields,
                     const std::vector<ethereum_receipt_log_shape> &shape) : base(ctx, false) {
            if (fields.size() != receipt_log_field_count(shape))
                throw std::invalid_argument("Invalid public log fields");
            std::vector<const zkevm_state *> executed;
            if constexpr (stage == GenerationStage::assignment) {
                for (const auto &s : states)
                    if (s.opcode() >= 0xa0 && s.opcode() <= 0xa4)
                        executed.push_back(&s);
                if (executed.size() != shape.size())
                    throw std::invalid_argument("Execution and receipt log counts differ");
            }
            for (std::size_t col = 0; col < 7; ++col)
                literal(0, col, 0);
            this->constrain(cell(fields[0], 7, 0) - shape.size());
            std::size_t index = 1, payload = 1 + shape.size();
            TYPE previous_counter {};
            std::size_t previous_native = 0;
            for (std::size_t i = 0; i < shape.size(); ++i) {
                const auto row = i + 1;
                const auto [topics, length] = shape[i];
                literal(1, 0, row);
                const auto call = cell(root, 1, row);
                TYPE counter {}, stack {}, offset {}, gap_low {}, gap_high {};
                if constexpr (stage == GenerationStage::assignment) {
                    const auto &s = *executed[i];
                    const auto current = s.rw_counter();
                    if (current <= previous_native)
                        throw std::invalid_argument("Log RW counters must increase");
                    counter = current;
                    stack = s.stack_size();
                    offset = length == 0 ? 0 : std::size_t(s.stack_top());
                    const auto gap = current - previous_native - 1;
                    gap_low = gap % 65536;
                    gap_high = gap / 65536;
                    previous_native = current;
                }
                this->allocate(counter, 2, row);
                this->allocate(stack, 3, row);
                this->allocate(offset, 4, row);
                const TYPE public_length = cell(fields.at(index + 21 + 32 * topics), 5, row);
                const TYPE public_topics = cell(fields.at(index + 20), 6, row);
                this->constrain(public_length - length);
                this->constrain(public_topics - topics);
                this->allocate(gap_low, 7, row);
                this->allocate(gap_high, 8, row);
                this->lookup(gap_low, "chunk_16_bits/full");
                this->lookup(gap_high, "chunk_16_bits/full");
                this->lookup(TYPE(511) - gap_high, "chunk_16_bits/full");
                this->constrain(counter - previous_counter - 1 - gap_low - 65536 * gap_high);
                previous_counter = counter;

                std::array<TYPE, 10> emitter {};
                for (std::size_t j = 0; j < 20; ++j) {
                    const auto byte = cell(fields.at(index++), j, payload);
                    this->copy_constrain(byte, storage[j]);
                    this->lookup(byte, "byte_range_table/full");
                    if (j % 2 == 0)
                        emitter[j / 2] = 256 * byte;
                    else
                        emitter[j / 2] += byte;
                }
                const auto emitter_call = cell(call, 32, payload++);
                this->lookup(rw_256_table<Field, stage>::call_context_read_only_16_bit_lookup(
                                 emitter_call, std::size_t(call_context_field::call_context_address), emitter),
                             "zkevm_rw_256");
                ++index;    // Topic count was bound on the header.
                for (std::size_t j = 0; j < topics; ++j, ++payload) {
                    std::array<TYPE, 16> topic {};
                    for (std::size_t k = 0; k < topic.size(); ++k) {
                        const auto hi = cell(fields.at(index++), k * 2, payload);
                        const auto lo = cell(fields.at(index++), k * 2 + 1, payload);
                        this->lookup(hi, "byte_range_table/full");
                        this->lookup(lo, "byte_range_table/full");
                        topic[k] = 256 * hi + lo;
                    }
                    const auto local_call = cell(call, 32, payload);
                    const auto local_stack = cell(stack, 33, payload);
                    const auto local_rw = cell(counter, 34, payload);
                    this->lookup(rw_256_table<Field, stage>::stack_16_bit_lookup(local_call, local_stack - 3 - j,
                                                                                 local_rw + 2 + j, TYPE(0), topic),
                                 "zkevm_rw_256");
                }
                ++index;    // Data length was bound on the header.
                for (std::size_t j = 0; j < length; ++j, ++payload) {
                    const auto byte = cell(fields.at(index++), 0, payload);
                    const auto local_call = cell(call, 1, payload);
                    const auto local_offset = cell(offset, 2, payload);
                    const auto local_rw = cell(counter, 3, payload);
                    this->lookup(byte, "byte_range_table/full");
                    this->lookup(rw_8_table<Field, stage>::memory_lookup(local_call, local_offset + j,
                                                                         local_rw + 2 + topics + j, TYPE(0), byte),
                                 "zkevm_rw_8");
                }
            }
            this->lookup_table("zkevm_receipt_logs", {0, 1, 2, 3, 4, 5, 6}, 0, 1 + shape.size());
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_small_field
