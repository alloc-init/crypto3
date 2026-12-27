#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <stdexcept>
#include <type_traits>
#include <variant>
#include <vector>

#include <nil/blueprint/bbf/generic.hpp>

namespace nil::blueprint::bbf::zkevm_small_field::precompiles {
    template<typename FieldType, GenerationStage stage>
    class identity : public generic_component<FieldType, stage> {
        using base = generic_component<FieldType, stage>;
        using base::allocate;
        using base::constrain;
        using base::copy_constrain;
        using base::lookup;
        using typename base::context_type;

        static constexpr std::size_t gas_limb_count = 4;
        static constexpr std::size_t limb_base = 1u << 16;
        static constexpr std::size_t gas_base = 15;
        static constexpr std::size_t gas_per_word = 3;
        static constexpr std::size_t word_bytes = 32;
        static_assert(FieldType::modulus > 2 * limb_base);

        enum byte_column : std::size_t { remaining, running_cost, row_success, has_byte, message_byte, result_byte };

        enum header_column : std::size_t {
            input_size_column = remaining,
            initial_cost_column = running_cost,
            success_column = row_success,
            output_size_column = has_byte,
            required_gas_column = message_byte,
            cost_low_column = result_byte,
            cost_high_column,
            supplied_gas_columns,
            difference_columns = supplied_gas_columns + gas_limb_count,
            borrow_columns = difference_columns + gas_limb_count,
            gas_left_columns = borrow_columns + gas_limb_count,
            witness_columns = gas_left_columns + gas_limb_count
        };

        static std::size_t required_gas_for(std::size_t size) {
            return gas_base + gas_per_word * (size / word_bytes + (size % word_bytes != 0));
        }

    public:
        using typename base::table_params;
        using typename base::TYPE;

        using gas_type = std::array<TYPE, gas_limb_count>;

        struct input_type {
            // Gas limbs start with the least significant 16 bits.
            gas_type gas;
            std::conditional_t<stage == GenerationStage::assignment, std::vector<std::uint8_t>, std::monostate> message;
        };

        TYPE input_size, output_size, required_gas, success;
        gas_type gas_left;
        std::vector<TYPE> input_bytes, output_bytes, input_active;

        static table_params get_minimal_requirements(std::size_t max_input_size) {
            const auto max_cost = required_gas_for(max_input_size);
            if (max_input_size == std::numeric_limits<std::size_t>::max() || max_input_size >= FieldType::modulus ||
                max_cost / limb_base >= limb_base || max_cost + limb_base >= FieldType::modulus) {
                throw std::invalid_argument("Invalid identity precompile capacity");
            }
            return {witness_columns, 1, 0, std::max(max_input_size + 1, gas_limb_count)};
        }

        static void allocate_public_inputs(context_type &context, input_type &input, std::size_t) {
            for (std::size_t i = 0; i < gas_limb_count; ++i) {
                context.allocate(input.gas[i], 0, i, column_type::public_input);
            }
        }

        identity(context_type &context, const input_type &input, std::size_t max_input_size) : base(context, false) {
            get_minimal_requirements(max_input_size);
            input_bytes.resize(max_input_size);
            output_bytes.resize(max_input_size);
            input_active.resize(max_input_size);
            TYPE cost_low, cost_high;
            if constexpr (stage == GenerationStage::assignment) {
                if (input.message.size() > max_input_size) {
                    throw std::invalid_argument("Identity precompile input exceeds its byte capacity");
                }
                input_size = input.message.size();
                const std::size_t cost = required_gas_for(input.message.size());
                required_gas = cost;
                cost_low = cost % limb_base;
                cost_high = cost / limb_base;
            }
            allocate(input_size, input_size_column, 0);
            allocate(required_gas, required_gas_column, 0);
            allocate(cost_low, cost_low_column, 0);
            allocate(cost_high, cost_high_column, 0);
            lookup(cost_low, "chunk_16_bits/full");
            lookup(cost_high, "chunk_16_bits/full");
            lookup(TYPE(required_gas_for(max_input_size) / limb_base) - cost_high, "chunk_16_bits/full");
            constrain(required_gas - cost_low - limb_base * cost_high);

            const gas_type cost_limbs = {cost_low, cost_high, TYPE(0), TYPE(0)};
            gas_type differences;
            TYPE previous_borrow = 0;
            for (std::size_t i = 0; i < gas_limb_count; ++i) {
                TYPE supplied = 0;
                TYPE borrow = 0;
                if constexpr (stage == GenerationStage::assignment) {
                    supplied = input.gas[i];
                    borrow = supplied.to_integral() < (cost_limbs[i] + previous_borrow).to_integral();
                    differences[i] = supplied + limb_base * borrow - cost_limbs[i] - previous_borrow;
                }
                allocate(supplied, supplied_gas_columns + i, 0);
                allocate(differences[i], difference_columns + i, 0);
                allocate(borrow, borrow_columns + i, 0);
                copy_constrain(supplied, input.gas[i]);
                lookup(supplied, "chunk_16_bits/full");
                lookup(differences[i], "chunk_16_bits/full");
                constrain(borrow * (1 - borrow));
                constrain(supplied + limb_base * borrow - cost_limbs[i] - previous_borrow - differences[i]);
                previous_borrow = borrow;
            }

            if constexpr (stage == GenerationStage::assignment) {
                success = 1 - previous_borrow;
                output_size = success * input_size;
            }
            allocate(success, success_column, 0);
            allocate(output_size, output_size_column, 0);
            constrain(success + previous_borrow - 1);
            constrain(output_size - success * input_size);
            for (std::size_t i = 0; i < gas_limb_count; ++i) {
                if constexpr (stage == GenerationStage::assignment) {
                    gas_left[i] = success * differences[i];
                }
                allocate(gas_left[i], gas_left_columns + i, 0);
                constrain(gas_left[i] - success * differences[i]);
            }

            TYPE bytes_left = input_size;
            TYPE cost = gas_base;
            TYPE succeeded = success;
            allocate(cost, initial_cost_column, 0);
            constrain(cost - gas_base);
            for (std::size_t i = 0; i < max_input_size; ++i) {
                auto &active = input_active[i];
                TYPE next_remaining = 0;
                TYPE next_cost = 0;
                TYPE next_success = 0;
                const std::size_t per_byte_cost = i % word_bytes == 0 ? gas_per_word : 0;
                if constexpr (stage == GenerationStage::assignment) {
                    active = i < input.message.size();
                    next_remaining = bytes_left - active;
                    next_cost = cost + per_byte_cost * active;
                    next_success = succeeded;
                    input_bytes[i] = i < input.message.size() ? input.message[i] : 0;
                    output_bytes[i] = succeeded * input_bytes[i];
                }
                const std::size_t row = i + 1;
                allocate(active, has_byte, row);
                allocate(next_remaining, remaining, row);
                allocate(next_cost, running_cost, row);
                allocate(next_success, row_success, row);
                allocate(input_bytes[i], message_byte, row);
                allocate(output_bytes[i], result_byte, row);

                constrain(active * (1 - active));
                constrain(bytes_left - next_remaining - active);
                constrain((1 - active) * next_remaining);
                constrain(next_cost - cost - per_byte_cost * active);
                constrain(next_success - succeeded);
                lookup(input_bytes[i], "byte_range_table/full");
                constrain((1 - active) * input_bytes[i]);
                constrain(output_bytes[i] - next_success * input_bytes[i]);
                bytes_left = next_remaining;
                cost = next_cost;
                succeeded = next_success;
            }
            constrain(bytes_left);
            copy_constrain(required_gas, cost);
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_small_field::precompiles
