#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <limits>
#include <numeric>
#include <stdexcept>
#include <variant>
#include <vector>

#include <nil/blueprint/zkevm_bbf/input_generators/basic_evm.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/precompiles/identity.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/rw_8.hpp>
#include <nil/blueprint/zkevm_bbf/types/identity_call.hpp>

namespace nil::blueprint::bbf::zkevm_small_field::precompiles {
    template<typename FieldType, GenerationStage stage>
    class identity_calls : public generic_component<FieldType, stage> {
        using base = generic_component<FieldType, stage>;
        using identity_type = identity<FieldType, stage>;
        using rw_table = rw_8_table<FieldType, stage>;
        using base::allocate;
        using base::constrain;
        using base::copy_constrain;
        using base::lookup;
        using base::lookup_table;
        using typename base::context_type;

        static constexpr std::size_t summary_columns = 7;
        static constexpr std::size_t binding_columns = 6;
        static constexpr std::size_t limb_base = 1u << 16;
        static_assert(FieldType::modulus > MAX_ZKEVM_GAS_BOUND);

    public:
        using typename base::table_params;
        using typename base::TYPE;
        using input_type =
            std::conditional_t<stage == GenerationStage::assignment, std::vector<identity_call_event>, std::monostate>;

        static table_params get_minimal_requirements(std::size_t max_calls, std::size_t max_input_size) {
            const auto one_call = identity_type::get_minimal_requirements(max_input_size);
            if (max_calls > std::numeric_limits<std::size_t>::max() / one_call.rows) {
                throw std::invalid_argument("IDENTITY call capacity overflows the row count");
            }
            return {summary_columns + one_call.witnesses + binding_columns, 0, 0,
                    std::max(max_calls + 1, max_calls * one_call.rows)};
        }

        static void allocate_public_inputs(context_type &, input_type &, std::size_t, std::size_t) {
        }

        identity_calls(context_type &context, const input_type &input, std::size_t max_calls,
                       std::size_t max_input_size) : base(context, false) {
            get_minimal_requirements(max_calls, max_input_size);
            const auto one_call = identity_type::get_minimal_requirements(max_input_size);
            if constexpr (stage == GenerationStage::assignment) {
                if (input.size() > max_calls) {
                    throw std::invalid_argument("IDENTITY call trace exceeds its call capacity");
                }
            }

            std::vector<std::size_t> identity_area(one_call.witnesses);
            std::iota(identity_area.begin(), identity_area.end(), summary_columns);
            const auto binding_start = summary_columns + one_call.witnesses;

            for (std::size_t call = 0; call < max_calls; ++call) {
                const auto header_row = call * one_call.rows;
                typename identity_type::input_type identity_input {};
                TYPE enabled, child_id;
                if constexpr (stage == GenerationStage::assignment) {
                    if (call < input.size()) {
                        const auto &event = input[call];
                        if (event.gas >= MAX_ZKEVM_GAS_BOUND || event.call_id >= FieldType::modulus) {
                            throw std::invalid_argument("IDENTITY call trace exceeds the zkEVM state bounds");
                        }
                        enabled = 1;
                        child_id = event.call_id;
                        identity_input.gas[0] = event.gas % limb_base;
                        identity_input.gas[1] = event.gas / limb_base;
                        identity_input.message = event.calldata;
                    }
                }
                for (std::size_t i = 0; i < identity_input.gas.size(); ++i) {
                    allocate(identity_input.gas[i], binding_start + i, header_row);
                }
                auto identity_context = context.subcontext(identity_area, header_row, one_call.rows);
                identity_type computation(identity_context, identity_input, max_input_size);

                TYPE gas_before, gas_after;
                if constexpr (stage == GenerationStage::assignment) {
                    gas_before = identity_input.gas[0] + limb_base * identity_input.gas[1];
                    gas_after = computation.gas_left[0] + limb_base * computation.gas_left[1];
                }
                allocate(gas_before, binding_start + 4, header_row);
                allocate(gas_after, binding_start + 5, header_row);
                constrain(identity_input.gas[2]);
                constrain(identity_input.gas[3]);
                constrain(gas_before - identity_input.gas[0] - limb_base * identity_input.gas[1]);
                constrain(gas_after - computation.gas_left[0] - limb_base * computation.gas_left[1]);
                lookup((MAX_ZKEVM_GAS_BOUND / limb_base - 1) - identity_input.gas[1], "chunk_16_bits/full");

                std::array<TYPE, summary_columns> summary {};
                if constexpr (stage == GenerationStage::assignment) {
                    summary = {
                        enabled,   child_id,           computation.input_size, gas_before, computation.output_size,
                        gas_after, computation.success};
                }
                for (std::size_t i = 0; i < summary.size(); ++i) {
                    allocate(summary[i], i, call);
                }
                constrain(summary[0] * (1 - summary[0]));
                constrain((1 - summary[0]) * summary[1]);
                constrain((1 - summary[0]) * summary[2]);
                constrain((1 - summary[0]) * summary[3]);
                copy_constrain(summary[2], computation.input_size);
                copy_constrain(summary[3], gas_before);
                copy_constrain(summary[4], computation.output_size);
                copy_constrain(summary[5], gas_after);
                copy_constrain(summary[6], computation.success);

                for (std::size_t i = 0; i < max_input_size; ++i) {
                    const auto row = header_row + i + 1;
                    TYPE local_id, local_input_size, local_success;
                    if constexpr (stage == GenerationStage::assignment) {
                        local_id = child_id;
                        local_input_size = computation.input_size;
                        local_success = computation.success;
                    }
                    allocate(local_id, binding_start, row);
                    allocate(local_input_size, binding_start + 1, row);
                    allocate(local_success, binding_start + 2, row);
                    copy_constrain(local_id, summary[1]);
                    copy_constrain(local_input_size, computation.input_size);
                    copy_constrain(local_success, computation.success);

                    TYPE output_active = computation.input_active[i] * local_success;
                    allocate(output_active, binding_start + 3, row);

                    if constexpr (stage == GenerationStage::constraints) {
                        const TYPE calldata_counter = local_id + call_context_readonly_field_amount + i;
                        auto calldata = rw_table::calldata_lookup(local_id, TYPE(i), calldata_counter, TYPE(1),
                                                                  computation.input_bytes[i]);
                        for (auto &value : calldata) {
                            value *= computation.input_active[i];
                        }
                        lookup(calldata, "zkevm_rw_8");

                        auto returndata =
                            rw_table::returndata_lookup(local_id, TYPE(i), calldata_counter + local_input_size, TYPE(1),
                                                        computation.output_bytes[i]);
                        for (auto &value : returndata) {
                            value *= output_active;
                        }
                        lookup(returndata, "zkevm_rw_8");
                    }
                }
            }

            std::vector<std::size_t> summary_area(summary_columns);
            std::iota(summary_area.begin(), summary_area.end(), std::size_t(0));
            for (const auto column : summary_area) {
                TYPE zero;
                allocate(zero, column, max_calls);
                constrain(zero);
            }
            lookup_table("zkevm_identity_calls", summary_area, 0, max_calls + 1);
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_small_field::precompiles
