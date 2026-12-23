#pragma once

#include <algorithm>
#include <array>
#include <limits>
#include <numeric>
#include <stdexcept>
#include <vector>

#include <nil/blueprint/zkevm_bbf/big_field/subcomponents/nil_poseidon_bytes.hpp>

namespace nil::blueprint::bbf::zkevm_big_field {
    template<typename Field, GenerationStage stage>
    class nil_poseidon_precompile : public generic_component<Field, stage> {
        using base = generic_component<Field, stage>;
        using hash = nil_poseidon_bytes<Field, stage>;
        using typename base::context_type;

    public:
        using typename base::table_params;
        using typename base::TYPE;
        struct input_type {
            std::vector<TYPE> payload;
            std::array<TYPE, 32> output;
        };

        static table_params get_minimal_requirements(std::size_t size) {
            if (size > std::numeric_limits<std::size_t>::max() - 64)
                throw std::length_error("Nil Poseidon payload exceeds the addressable circuit size");
            const auto operations = (size + 31) / 32 + hash::get_rows(size);
            return {hash::witness_columns, 1, hash::constant_columns, std::max(size + 32, operations)};
        }

        static void allocate_public_inputs(context_type &ctx, input_type &input, std::size_t size) {
            if constexpr (stage == GenerationStage::constraints)
                input.payload.resize(size);
            if (input.payload.size() != size)
                throw std::invalid_argument("Nil Poseidon payload size differs from setup");
            std::size_t row = 0;
            for (auto &byte : input.payload)
                ctx.allocate(byte, 0, row++, column_type::public_input);
            for (auto &byte : input.output)
                ctx.allocate(byte, 0, row++, column_type::public_input);
        }

        nil_poseidon_precompile(context_type &ctx, const input_type &input, std::size_t size) : base(ctx, false) {
            std::vector<TYPE> bytes(size);
            for (std::size_t i = 0; i < size; ++i) {
                if constexpr (stage == GenerationStage::assignment)
                    bytes[i] = input.payload[i];
                this->allocate(bytes[i], i % 32, i / 32);
                this->copy_constrain(bytes[i], input.payload[i]);
                this->lookup(bytes[i], "byte_range_table/full");
            }
            std::vector<std::size_t> columns(hash::witness_columns);
            std::iota(columns.begin(), columns.end(), 0);
            auto hash_ctx = ctx.subcontext(columns, (size + 31) / 32, hash::get_rows(size));
            const hash sponge(hash_ctx, bytes);
            for (std::size_t i = 0; i < input.output.size(); ++i)
                this->copy_constrain(sponge.digest[i], input.output[i]);
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_big_field
