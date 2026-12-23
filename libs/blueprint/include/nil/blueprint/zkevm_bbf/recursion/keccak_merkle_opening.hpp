#pragma once

#include <array>
#include <cstdint>
#include <numeric>
#include <vector>
#include <nil/blueprint/zkevm_bbf/big_field/subcomponents/canonical_field_bytes.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/keccak_single_block_bytes.hpp>
#include <nil/crypto3/algebra/fields/alt_bn128/scalar_field.hpp>

namespace nil::blueprint::bbf::zkevm_recursion {
    // A binary Crypto3 Merkle opening. The index and serialized leaf are public so
    // a parent verifier can bind them to its transcript and opened field values.
    template<typename Field, GenerationStage stage>
    class keccak_merkle_opening : public generic_component<Field, stage> {
        static_assert(std::is_same_v<Field, crypto3::algebra::fields::alt_bn128_scalar_field<254>>);
        using base = generic_component<Field, stage>;
        using hash = zkevm_small_field::keccak_single_block_bytes<Field, stage>;

    public:
        using typename base::context_type;
        using typename base::table_params;
        using typename base::TYPE;
        using digest = std::array<TYPE, 32>;
        static constexpr bool reproducible_setup = true;
        struct input_type {
            std::vector<TYPE> leaf;
            digest root;
            TYPE index;
            std::vector<digest> siblings;
        };
        static table_params get_minimal_requirements(std::size_t leaf_size, std::size_t height) {
            if (height > 63)
                throw std::invalid_argument("Merkle index exceeds the supported width");
            return {hash::witnesses, 1, 0, hash::get_rows(leaf_size) + height * (2 + hash::get_rows(64)) + 1};
        }
        static void allocate_public_inputs(context_type &ctx, input_type &data, std::size_t leaf_size, std::size_t) {
            if constexpr (stage == GenerationStage::constraints)
                data.leaf.resize(leaf_size);
            if (data.leaf.size() != leaf_size)
                throw std::invalid_argument("Incorrect Merkle leaf length");
            std::size_t row = 0;
            for (auto &byte : data.leaf)
                ctx.allocate(byte, 0, row++, column_type::public_input);
            for (auto &byte : data.root)
                ctx.allocate(byte, 0, row++, column_type::public_input);
            ctx.allocate(data.index, 0, row, column_type::public_input);
        }
        keccak_merkle_opening(context_type &ctx, const input_type &data, std::size_t leaf_size, std::size_t height) :
            base(ctx, false) {
            if constexpr (stage == GenerationStage::assignment) {
                if (data.siblings.size() != height || (data.index.to_integral() >> height) != 0)
                    throw std::invalid_argument("Invalid Merkle path height or leaf index");
            }
            std::vector<std::size_t> columns(hash::witnesses);
            std::iota(columns.begin(), columns.end(), 0);
            auto leaf_ctx = ctx.subcontext(columns, 0, hash::get_rows(leaf_size));
            const hash leaf(leaf_ctx, data.leaf);
            digest current = leaf.result;
            std::size_t row = hash::get_rows(leaf_size);
            // Decompose the independently supplied index. No path direction bits
            // are accepted separately from the index.
            TYPE index = TYPE(0);
            for (std::size_t level = 0; level < height; ++level) {
                TYPE right {};
                if constexpr (stage == GenerationStage::assignment)
                    right = static_cast<unsigned>((data.index.to_integral() >> level) & 1);
                this->allocate(right, 0, row);
                this->constrain(right * (right - 1));
                // Carry the index through local cells, including across hash gadgets.
                TYPE previous = local(index, 1, row);
                index = previous + right * (std::uint64_t {1} << level);
                this->allocate(index, 2, row);
                std::array<TYPE, 64> pair {};
                for (std::size_t i = 0; i < current.size(); ++i) {
                    TYPE sibling {};
                    if constexpr (stage == GenerationStage::assignment)
                        sibling = data.siblings[level][i];
                    this->allocate(sibling, 3 + i, row);
                    const TYPE own = local(current[i], 35 + i, row);
                    pair[i] = own + right * (sibling - own);
                    pair[i + 32] = sibling + own - pair[i];
                    this->allocate(pair[i], i, row + 1);
                    this->allocate(pair[i + 32], i + 32, row + 1);
                }
                row += 2;
                auto parent_ctx = ctx.subcontext(columns, row, hash::get_rows(64));
                const hash parent(parent_ctx, pair);
                current = parent.result;
                row += hash::get_rows(64);
            }
            const TYPE final_index = local(index, 0, row);
            this->copy_constrain(final_index, data.index);
            for (std::size_t i = 0; i < current.size(); ++i)
                this->copy_constrain(current[i], data.root[i]);
        }

    private:
        TYPE local(const TYPE &source, std::size_t column, std::size_t row) {
            TYPE cell {};
            if constexpr (stage == GenerationStage::assignment)
                cell = source;
            this->allocate(cell, column, row);
            if constexpr (stage == GenerationStage::constraints) {
                using var = typename TYPE::variable_type;
                if (crypto3::zk::snark::expression_is_variable_visitor<var>::is_var(source))
                    this->copy_constrain(cell, source);
                else
                    this->constrain(cell - source);
            }
            return cell;
        }
    };

    // The step-1 FRI commitment opens two BN254 evaluations in Crypto3 wire
    // order. Exposing these as scalars permits direct wiring to the fold circuit.
    template<typename Field, GenerationStage stage>
    class settlement_fri_pair_opening : public generic_component<Field, stage> {
        using base = generic_component<Field, stage>;
        using path = keccak_merkle_opening<Field, stage>;

    public:
        using typename base::context_type;
        using typename base::table_params;
        using typename base::TYPE;
        using digest = typename path::digest;
        static constexpr bool reproducible_setup = true;
        struct input_type {
            std::array<TYPE, 2> evaluations;
            digest root;
            TYPE index;
            std::vector<digest> siblings;
        };
        static table_params get_minimal_requirements(std::size_t height) {
            auto params = path::get_minimal_requirements(64, height);
            params.rows += 64;
            return params;
        }
        static void allocate_public_inputs(context_type &ctx, input_type &data, std::size_t) {
            std::size_t row = 0;
            for (auto &value : data.evaluations)
                ctx.allocate(value, 0, row++, column_type::public_input);
            for (auto &byte : data.root)
                ctx.allocate(byte, 0, row++, column_type::public_input);
            ctx.allocate(data.index, 0, row, column_type::public_input);
        }
        settlement_fri_pair_opening(context_type &ctx, const input_type &data, std::size_t height) : base(ctx, false) {
            typename path::input_type opening {{}, data.root, data.index, data.siblings};
            std::size_t row = 0;
            for (const auto &value : data.evaluations) {
                auto bytes = zkevm_big_field::canonical_field_bytes<Field, stage>(*this, value, row);
                opening.leaf.insert(opening.leaf.end(), bytes.begin(), bytes.end());
            }
            const auto params = path::get_minimal_requirements(64, height);
            std::vector<std::size_t> columns(params.witnesses);
            std::iota(columns.begin(), columns.end(), 0);
            auto path_context = ctx.subcontext(columns, row, params.rows);
            path(path_context, opening, 64, height);
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_recursion
