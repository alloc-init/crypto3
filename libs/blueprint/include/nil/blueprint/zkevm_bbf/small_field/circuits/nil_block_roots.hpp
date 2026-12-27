#pragma once

#include <cstdint>
#include <vector>

#include <nil/blueprint/bbf/generic.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_block_data.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    // The verifier supplies the canonical BlockData bytes in public column 0.
    // A parent component can constrain computed trie roots against these cells.
    template<typename FieldType, GenerationStage stage>
    class nil_block_roots : public generic_component<FieldType, stage> {
        using base = generic_component<FieldType, stage>;
        using typename base::context_type;

    public:
        using typename base::table_params;
        using typename base::TYPE;
        using input_type = std::vector<TYPE>;
        using root_type = nil_block_data_roots<TYPE>;
        root_type roots;

        static constexpr table_params get_minimal_requirements() {
            return {1, 1, 0, root_type::encoded_size};
        }

        template<typename VerificationField>
        static std::vector<std::vector<typename VerificationField::value_type>>
            verifier_public_inputs(std::span<const std::uint8_t> header) {
            nil_block_data_roots<std::uint8_t>::read(header);
            return {std::vector<typename VerificationField::value_type>(header.begin(), header.end())};
        }

        static void allocate_public_inputs(context_type &context, input_type &input) {
            if constexpr (stage == GenerationStage::constraints) {
                input.resize(root_type::encoded_size);
            }
            root_type::check_size(input.size());
            for (std::size_t i = 0; i < input.size(); ++i) {
                context.allocate(input[i], 0, i, column_type::public_input);
            }
        }

        nil_block_roots(context_type &context, const input_type &input) :
            base(context, false), roots(root_type::read(input)) {
            for (std::size_t i = 0; i < input.size(); ++i) {
                TYPE byte;
                if constexpr (stage == GenerationStage::assignment) {
                    byte = input[i];
                }
                this->allocate(byte, 0, i);
                this->copy_constrain(byte, input[i]);
                this->lookup(byte, "byte_range_table/full");
                if (i >= root_type::gas_price_offset_position && i < root_type::gas_price_start) {
                    this->constrain(byte - root_type::gas_price_offset_bytes[i - root_type::gas_price_offset_position]);
                }
            }
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_small_field
