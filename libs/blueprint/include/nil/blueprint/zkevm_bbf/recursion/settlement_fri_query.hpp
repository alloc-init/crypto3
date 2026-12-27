#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <type_traits>
#include <vector>
#include <nil/blueprint/bbf/generic.hpp>
#include <nil/crypto3/algebra/fields/alt_bn128/scalar_field.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/alt_bn128.hpp>
#include <nil/crypto3/math/algorithms/unity_root.hpp>

namespace nil::blueprint::bbf::zkevm_recursion {
    // One binary FRI query for the native BN254 settlement profile. Its domains
    // have fourfold expansion and one fold per root. The final degree is at most 1.
    template<typename Field, GenerationStage stage>
    class settlement_fri_query : public generic_component<Field, stage> {
        using base = generic_component<Field, stage>;
        static_assert(std::is_same_v<Field, crypto3::algebra::fields::alt_bn128_scalar_field<254>>);

    public:
        using typename base::context_type;
        using typename base::table_params;
        using typename base::TYPE;
        using pair = std::array<TYPE, 2>;
        static constexpr bool reproducible_setup = true;

        struct input_type {
            TYPE index;
            std::vector<TYPE> challenges, leaf_indices;
            std::vector<pair> evaluations;           // Canonical low-index then high-index value at each level.
            std::vector<TYPE> final_coefficients;    // Constant and optional linear coefficient.

            template<typename Visitor>
            void visit(Visitor visitor) {
                visitor(index);
                for (auto &value : challenges)
                    visitor(value);
                for (auto &index : leaf_indices)
                    visitor(index);
                for (auto &values : evaluations)
                    for (auto &value : values)
                        visitor(value);
                for (auto &value : final_coefficients)
                    visitor(value);
            }
        };

        static table_params get_minimal_requirements(std::size_t degree_log) {
            if (degree_log < 2 || degree_log > 26)
                throw std::invalid_argument("Unsupported BN254 settlement FRI degree");
            // There are r = degree_log - 1 folds and a radix-two domain of 2^(degree_log + 2).
            return {9, 1, 0, 4 * (degree_log - 1) + 5};
        }

        static void allocate_public_inputs(context_type &ctx, input_type &data, std::size_t degree_log) {
            get_minimal_requirements(degree_log);
            const auto rounds = degree_log - 1;
            if constexpr (stage == GenerationStage::constraints) {
                data.challenges.resize(rounds);
                data.leaf_indices.resize(rounds);
                data.evaluations.resize(rounds + 1);
                data.final_coefficients.resize(2);
            }
            if (data.challenges.size() != rounds || data.leaf_indices.size() != rounds ||
                data.evaluations.size() != rounds + 1)
                throw std::invalid_argument("Invalid settlement FRI query shape");
            if (data.final_coefficients.empty() || data.final_coefficients.size() > 2)
                throw std::invalid_argument("Settlement FRI final polynomial degree exceeds the trusted bound");
            data.final_coefficients.resize(2);
            std::size_t row = 0;
            data.visit([&](auto &cell) { ctx.allocate(cell, 0, row++, column_type::public_input); });
        }

        settlement_fri_query(context_type &ctx, const input_type &in, std::size_t degree_log) : base(ctx, false) {
            const auto width = degree_log + 2;
            const auto rounds = degree_log - 1;
            auto generator = crypto3::math::unity_root<Field>(std::size_t {1} << width);
            std::vector<TYPE> bits(width);
            TYPE index {}, point {};
            this->allocate(index, 0, 0);
            this->constrain(index);
            if constexpr (stage == GenerationStage::assignment)
                point = 1;
            this->allocate(point, 1, 0);
            this->constrain(point - 1);
            for (std::size_t j = 0; j < width; ++j) {
                const auto row = j + 1;
                if constexpr (stage == GenerationStage::assignment)
                    bits[j] = static_cast<unsigned>((in.index.to_integral() >> j) & 1);
                this->allocate(bits[j], 0, row);
                this->constrain(bits[j] * (bits[j] - 1));
                index = local(index, 1, row) + bits[j] * (std::uint64_t {1} << j);
                this->allocate(index, 2, row);
                // The leaf of round i has index I mod (N_i/2). Its opened pair
                // always puts the lower indexed point first, even for an upper-half query.
                if (j < width - 1) {
                    point = local(point, 3, row) * (1 + bits[j] * (generator - 1));
                    this->allocate(point, 4, row);
                    generator *= generator;
                }
                const auto count = j + 1;
                if (count < width && width - 1 - count < rounds)
                    this->copy_constrain(index, in.leaf_indices[width - 1 - count]);
            }
            this->copy_constrain(index, in.index);

            std::size_t row = width + 1;
            for (std::size_t i = 0; i < rounds; ++i, ++row) {
                const TYPE x = local(point, 0, row);
                const TYPE l = local(in.evaluations[i][0], 1, row);
                const TYPE r = local(in.evaluations[i][1], 2, row);
                const TYPE alpha = local(in.challenges[i], 3, row);
                const TYPE right = local(bits[width - i - 2], 4, row);
                const TYPE next_l = local(in.evaluations[i + 1][0], 5, row);
                const TYPE next_r = local(in.evaluations[i + 1][1], 6, row);
                TYPE selected = next_l + right * (next_r - next_l);
                this->allocate(selected, 7, row);
                // Interpolate ((x,l),(-x,r)) at alpha. The first point is a
                // product of roots of unity and hence never zero.
                this->constrain(2 * x * selected - x * (l + r) - alpha * (l - r));
                point = x * x * (1 - 2 * right);
                this->allocate(point, 8, row);
            }
            const TYPE x = local(point, 0, row);
            const TYPE c0 = local(in.final_coefficients[0], 1, row);
            const TYPE c1 = local(in.final_coefficients[1], 2, row);
            const TYPE l = local(in.evaluations.back()[0], 3, row);
            const TYPE r = local(in.evaluations.back()[1], 4, row);
            this->constrain(l - c0 - c1 * x);
            this->constrain(r - c0 + c1 * x);
        }

    private:
        TYPE local(const TYPE &source, std::size_t column, std::size_t row) {
            TYPE value {};
            if constexpr (stage == GenerationStage::assignment)
                value = source;
            this->allocate(value, column, row);
            this->copy_constrain(value, source);
            return value;
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_recursion
