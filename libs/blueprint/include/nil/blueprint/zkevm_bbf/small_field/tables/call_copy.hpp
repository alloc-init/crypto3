#pragma once

#include <array>
#include <cstddef>
#include <numeric>
#include <stdexcept>
#include <variant>
#include <vector>

#include <nil/blueprint/zkevm_bbf/small_field/tables/copy.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename FieldType, GenerationStage stage>
    class call_copy : public generic_component<FieldType, stage> {
        using base = generic_component<FieldType, stage>;
        using copy_table_type = copy_table<FieldType, stage>;
        using base::allocate;
        using base::constrain;
        using base::lookup;
        using base::lookup_table;
        using typename base::context_type;

        enum data_column : std::size_t {
            header,
            byte,
            memory_to_calldata,
            memory_to_returndata,
            returndata_to_memory,
            source_id,
            destination_id,
            source_address,
            destination_address,
            source_rw,
            destination_rw,
            remaining,
            value,
            calldata_to_memory
        };

    public:
        using typename base::table_params;
        using typename base::TYPE;
        using input_type =
            std::conditional_t<stage == GenerationStage::assignment, std::vector<copy_event>, std::monostate>;

        static table_params get_minimal_requirements(std::size_t max_rows, bool copy_calldata = false) {
            if (max_rows == 0 || max_rows >= FieldType::modulus) {
                throw std::invalid_argument("Invalid call-copy row capacity");
            }
            return {copy_table_type::get_witness_amount() + calldata_to_memory + std::size_t(copy_calldata), 0, 0,
                    max_rows};
        }

        static void allocate_public_inputs(context_type &, input_type &, std::size_t) {
        }

        call_copy(context_type &context, const input_type &input, std::size_t max_rows, bool copy_calldata = false,
                  bool copy_memory = false) : base(context, false) {
            get_minimal_requirements(max_rows);
            using row_type = std::array<TYPE, calldata_to_memory + 1>;
            std::vector<row_type> rows(max_rows);
            if constexpr (stage == GenerationStage::assignment) {
                std::size_t next_row = 0;
                for (const auto &event : input) {
                    const bool src_memory = event.source_type == copy_operand_type::memory;
                    const bool to_calldata = src_memory && event.destination_type == copy_operand_type::calldata;
                    const bool to_returndata = src_memory && event.destination_type == copy_operand_type::returndata;
                    const bool to_memory = event.source_type == copy_operand_type::returndata &&
                                           event.destination_type == copy_operand_type::memory;
                    const bool from_calldata = copy_calldata && event.source_type == copy_operand_type::calldata &&
                                               event.destination_type == copy_operand_type::memory;
                    const bool within_memory =
                        copy_memory && src_memory && event.destination_type == copy_operand_type::memory;
                    if ((!to_calldata && !to_returndata && !to_memory && !from_calldata && !within_memory) ||
                        event.length == 0) {
                        continue;
                    }
                    // Keep a terminal row to close the last byte sequence and supply the disabled tuple.
                    if (max_rows - next_row < 2 || event.length > max_rows - next_row - 2 ||
                        event.size() != event.length) {
                        throw std::invalid_argument(
                            "Call-copy event has invalid length or exceeds the circuit capacity");
                    }
                    row_type start {};
                    start[header] = 1;
                    start[memory_to_calldata] = to_calldata;
                    start[memory_to_returndata] = to_returndata;
                    start[returndata_to_memory] = to_memory;
                    start[calldata_to_memory] = from_calldata;
                    start[source_id] = event.source_id;
                    start[destination_id] = event.destination_id;
                    start[source_address] = event.src_counter_1;
                    start[destination_address] = event.dst_counter_1;
                    start[source_rw] = event.src_counter_2;
                    start[destination_rw] = event.dst_counter_2;
                    start[remaining] = event.length;
                    rows[next_row++] = start;

                    start[header] = 0;
                    start[byte] = 1;
                    for (std::size_t i = 0; i < event.length; ++i) {
                        auto data = start;
                        data[source_address] += i;
                        data[destination_address] += i;
                        data[source_rw] += i;
                        data[destination_rw] += i;
                        data[remaining] = event.length - i - 1;
                        data[value] = event.get_value(i);
                        rows[next_row++] = data;
                    }
                }
            }

            const auto num_summary = copy_table_type::get_witness_amount();
            for (std::size_t i = 0; i < rows.size(); ++i) {
                auto &row = rows[i];
                for (std::size_t column = 0; column < calldata_to_memory + std::size_t(copy_calldata); ++column) {
                    allocate(row[column], num_summary + column, i);
                }
                const TYPE active = row[header] + row[byte];
                for (const auto flag : {header, byte, memory_to_calldata, memory_to_returndata, returndata_to_memory}) {
                    constrain(row[flag] * (1 - row[flag]));
                }
                constrain(row[header] * row[byte]);
                TYPE unassigned =
                    active - row[memory_to_calldata] - row[memory_to_returndata] - row[returndata_to_memory];
                if (copy_calldata) {
                    constrain(row[calldata_to_memory] * (1 - row[calldata_to_memory]));
                    unassigned -= row[calldata_to_memory];
                }
                // The remaining active tag represents memory-to-memory. The byte rows
                // inherit every explicit tag from the header, so they inherit this tag too.
                if (copy_memory)
                    constrain(unassigned * (1 - unassigned));
                else
                    constrain(unassigned);

                using copy_type = copy_operand_type;
                TYPE src_type = std::size_t(copy_type::memory) * (active - row[returndata_to_memory]) +
                                std::size_t(copy_type::returndata) * row[returndata_to_memory];
                TYPE dst_type = std::size_t(copy_type::calldata) * row[memory_to_calldata] +
                                std::size_t(copy_type::returndata) * row[memory_to_returndata] +
                                std::size_t(copy_type::memory) * row[returndata_to_memory];
                if (copy_calldata) {
                    src_type += (TYPE(std::size_t(copy_type::calldata)) - std::size_t(copy_type::memory)) *
                                row[calldata_to_memory];
                    dst_type += std::size_t(copy_type::memory) * row[calldata_to_memory];
                }
                if (copy_memory)
                    dst_type += std::size_t(copy_type::memory) * unassigned;
                std::vector<TYPE> summary(num_summary);
                summary[copy_table_type::src_type_index] = src_type;
                summary[copy_table_type::src_id_index] = row[source_id];
                summary[copy_table_type::src_counter_1_index] = row[source_address];
                summary[copy_table_type::src_counter_2_index] = row[source_rw];
                summary[copy_table_type::dst_type_index] = dst_type;
                summary[copy_table_type::dst_counter_1_index - 1] = row[destination_id];
                summary[copy_table_type::dst_counter_1_index] = row[destination_address];
                summary[copy_table_type::dst_counter_2_index] = row[destination_rw];
                summary[copy_table_type::length_index] = row[remaining];
                for (std::size_t column = 0; column < summary.size(); ++column) {
                    const TYPE expected = row[header] * summary[column];
                    TYPE cell;
                    if constexpr (stage == GenerationStage::assignment) {
                        cell = expected;
                    }
                    allocate(cell, column, i);
                    constrain(cell - expected);
                }

                constrain((1 - row[byte]) * row[value]);
                lookup(row[value], "byte_range_table/full");
                if constexpr (stage == GenerationStage::constraints) {
                    using rw_type = rw_operation_type;
                    TYPE src_op = std::size_t(rw_type::memory) * (active - row[returndata_to_memory]) +
                                  std::size_t(rw_type::returndata) * row[returndata_to_memory];
                    TYPE dst_op = std::size_t(rw_type::calldata) * row[memory_to_calldata] +
                                  std::size_t(rw_type::returndata) * row[memory_to_returndata] +
                                  std::size_t(rw_type::memory) * row[returndata_to_memory];
                    if (copy_calldata) {
                        src_op += (TYPE(std::size_t(rw_type::calldata)) - std::size_t(rw_type::memory)) *
                                  row[calldata_to_memory];
                        dst_op += std::size_t(rw_type::memory) * row[calldata_to_memory];
                    }
                    if (copy_memory)
                        dst_op += std::size_t(rw_type::memory) * unassigned;
                    const TYPE enabled = row[byte];
                    const TYPE data = row[value];
                    lookup({enabled * src_op, enabled * row[source_id], enabled * row[source_address],
                            enabled * row[source_rw], TYPE(0), data},
                           "zkevm_rw_8");
                    lookup({enabled * dst_op, enabled * row[destination_id], enabled * row[destination_address],
                            enabled * row[destination_rw], enabled, data},
                           "zkevm_rw_8");
                }
            }

            constrain(rows.front()[byte]);
            constrain(rows.back()[header]);
            constrain(rows.back()[byte]);
            for (std::size_t i = 1; i < rows.size(); ++i) {
                const auto &previous = rows[i - 1];
                const auto &current = rows[i];
                const TYPE next_byte = current[byte];
                constrain(previous[header] * (1 - next_byte));
                constrain((1 - previous[header] - previous[byte]) * next_byte);
                constrain(previous[byte] * (1 - next_byte) * previous[remaining]);
                constrain(next_byte * (previous[remaining] - current[remaining] - 1));
                for (const auto column :
                     {memory_to_calldata, memory_to_returndata, returndata_to_memory, source_id, destination_id}) {
                    constrain(next_byte * (current[column] - previous[column]));
                }
                if (copy_calldata)
                    constrain(next_byte * (current[calldata_to_memory] - previous[calldata_to_memory]));
                // The header holds the start of the first byte. Later bytes advance both endpoints.
                for (const auto column : {source_address, destination_address, source_rw, destination_rw}) {
                    constrain(next_byte * (current[column] - previous[column] - previous[byte]));
                }
            }

            std::vector<std::size_t> summary_area(num_summary);
            std::iota(summary_area.begin(), summary_area.end(), std::size_t(0));
            lookup_table("zkevm_call_copy", summary_area, 0, max_rows);
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_small_field
