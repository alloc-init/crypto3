//---------------------------------------------------------------------------//
// Copyright (c) 2024 Dmitrii Tabalin <d.tabalin@nil.foundation>
// Copyright (c) 2024 Elena Tatuzova <e.tatuzova@nil.foundation>
//
// MIT License
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.
//---------------------------------------------------------------------------//

#pragma once

#include "nil/blueprint/components/algebra/fields/plonk/addition.hpp"
#include "nil/blueprint/components/algebra/fields/plonk/multiplication.hpp"
#include "nil/blueprint/components/systems/snark/plonk/placeholder/detail/expression_evaluation_component.hpp"
#include <algorithm>
#include <tuple>
#include <utility>

#include <nil/crypto3/zk/snark/arithmetization/plonk/assignment.hpp>
#include <nil/crypto3/zk/snark/arithmetization/plonk/constraint.hpp>
#include <nil/crypto3/zk/snark/arithmetization/plonk/constraint_system.hpp>
#include <nil/crypto3/zk/snark/arithmetization/plonk/variable.hpp>

#include <nil/blueprint/blueprint/plonk/circuit.hpp>
#include <nil/blueprint/blueprint/plonk/assignment.hpp>
#include <nil/blueprint/component.hpp>
#include <nil/blueprint/manifest.hpp>

namespace nil {
    namespace blueprint {
        namespace components {
            using detail::expression_evaluation_component;

            template<typename ArithmetizationType>
            class final_polynomial_check;

            // checks that the polynomial defined by power + 1 coefficients has values equal to 2*lambda passed values
            // at 2*lambda points of the form (s, -s)
            // (where one of the points is passed, and the other one is inferred)
            // coefficients passed highest to lowest power
            template<typename BlueprintFieldType>
            class final_polynomial_check<crypto3::zk::snark::plonk_constraint_system<BlueprintFieldType>>
                : public plonk_component<BlueprintFieldType> {
            public:
                using component_type = plonk_component<BlueprintFieldType>;

                using var = typename component_type::var;
                using constraint_type = nil::crypto3::zk::snark::plonk_constraint<BlueprintFieldType>;
                using manifest_type = nil::blueprint::plonk_component_manifest;
                using expression_evaluator_type = plonk_expression_evaluation_component<BlueprintFieldType>;

                std::size_t power;
                std::size_t lambda;

                std::size_t rows_amount;
                static constexpr std::size_t gates_amount = 1;

                class gate_manifest_type : public component_gate_manifest {
                public:
                    gate_manifest_type(std::size_t witnesses, std::size_t power) :
                        coefficient_columns(coefficient_count(power)), point_columns(point_stride(power)),
                        points_per_row((witnesses - coefficient_columns) / point_columns) {
                    }

                    std::uint32_t gates_amount() const override {
                        return final_polynomial_check::gates_amount;
                    }

                    bool operator<(const component_gate_manifest *other) const override {
                        const auto *rhs = static_cast<const gate_manifest_type *>(other);
                        return std::tie(coefficient_columns, point_columns, points_per_row) <
                               std::tie(rhs->coefficient_columns, rhs->point_columns, rhs->points_per_row);
                    }

                private:
                    std::size_t coefficient_columns, point_columns, points_per_row;
                };

                static gate_manifest get_gate_manifest(std::size_t witness_amount, std::size_t power, std::size_t) {
                    return gate_manifest_type(witness_amount, power);
                }

                static manifest_type get_manifest(std::size_t, std::size_t) {
                    static manifest_type manifest =
                        manifest_type(std::shared_ptr<manifest_param>(new manifest_single_value_param(15)), true);
                    return manifest;
                }

                static constexpr std::size_t chunk_size = 8;

                static constexpr std::size_t coefficient_count(std::size_t power) {
                    return std::min(power + 1, chunk_size);
                }

                static constexpr std::size_t point_stride(std::size_t power) {
                    return power < chunk_size ? 3 : 5;
                }

                static constexpr std::size_t chunk_count(std::size_t power) {
                    return power == 0 ? 1 : 1 + (power - 1) / chunk_size;
                }

                static constexpr std::size_t get_rows_amount(std::size_t witness_amount, std::size_t power,
                                                             std::size_t lambda) {
                    const auto points_per_row = (witness_amount - coefficient_count(power)) / point_stride(power);
                    return (lambda / points_per_row + (lambda % points_per_row != 0)) * chunk_count(power);
                }

                void assign_padding_zero(
                    assignment<crypto3::zk::snark::plonk_constraint_system<BlueprintFieldType>> &assignment,
                    std::size_t start_row) const {
                    if (lambda != 0 && power >= chunk_size && power % chunk_size != 0) {
                        assignment.constant(this->C(0), start_row) = 0;
                    }
                }

                struct input_type {
                    std::vector<var> coefficients;
                    std::vector<var> points;
                    std::vector<var> values;

                    std::vector<std::reference_wrapper<var>> all_vars() {
                        std::vector<std::reference_wrapper<var>> result;
                        for (auto &coefficient : coefficients) {
                            result.push_back(coefficient);
                        }
                        for (auto &point : points) {
                            result.push_back(point);
                        }
                        for (auto &value : values) {
                            result.push_back(value);
                        }
                        return result;
                    }
                };

                // Each point occupies [x, y(x), y(-x)] in the one-row layout.
                // Longer polynomials use [x, in(x), in(-x), out(x), out(-x)]
                // after the eight shared coefficient columns.
                template<typename ReadColumn>
                auto evaluate_chunk(const ReadColumn &read, std::size_t x_column) const {
                    const bool chunked = power >= chunk_size;
                    const auto x = read(x_column);
                    auto positive = read(chunked ? x_column + 1 : 0);
                    auto negative = read(chunked ? x_column + 2 : 0);
                    for (std::size_t k = chunked ? 0 : 1; k < coefficient_count(power); ++k) {
                        const auto coefficient = read(k);
                        positive = coefficient + positive * x;
                        negative = coefficient - negative * x;
                    }
                    return std::make_pair(positive, negative);
                }

                template<typename CopyCell, typename AssignIntermediate>
                void wire_rows(const input_type &input, std::size_t start_row, const CopyCell &copy,
                               const AssignIntermediate &assign_intermediate) const {
                    BOOST_ASSERT(input.coefficients.size() == power + 1);
                    BOOST_ASSERT(input.points.size() == lambda);
                    BOOST_ASSERT(input.values.size() == 2 * lambda);

                    const bool chunked = power >= chunk_size;
                    const auto coefficients = coefficient_count(power);
                    const auto stride = point_stride(power);
                    const auto points_per_row = (this->witness_amount() - coefficients) / stride;
                    const auto chunks = chunk_count(power);
                    const auto padding = chunked ? chunks * chunk_size - power : 0;
                    const var zero(this->C(0), start_row, false, var::column_type::constant);
                    // Leading zero coefficients allow every chunk to use the same gate.
                    auto coefficient = [&](std::size_t index) {
                        return index < padding ? zero : input.coefficients[index - padding];
                    };

                    std::size_t row = start_row;
                    for (std::size_t first = 0; first < lambda; first += points_per_row) {
                        for (std::size_t chunk = 0; chunk < chunks; ++chunk, ++row) {
                            auto cell = [&](std::size_t column) { return var(this->W(column), row, false); };
                            for (std::size_t k = 0; k < coefficients; ++k) {
                                copy(cell(k), coefficient(chunked ? 1 + chunk * chunk_size + k : k));
                            }
                            for (std::size_t lane = 0; lane < points_per_row; ++lane) {
                                const auto point = std::min(first + lane, lambda - 1);
                                const auto x = coefficients + lane * stride;
                                const auto out = x + stride - 2;
                                copy(cell(x), input.points[point]);
                                if (chunked) {
                                    for (std::size_t sign = 0; sign < 2; ++sign) {
                                        const auto prior =
                                            chunk == 0 ? coefficient(0) : var(this->W(out + sign), row - 1, false);
                                        copy(cell(x + 1 + sign), prior);
                                    }
                                }
                                if (chunk + 1 == chunks) {
                                    copy(cell(out), input.values[2 * point]);
                                    copy(cell(out + 1), input.values[2 * point + 1]);
                                } else {
                                    assign_intermediate(row, x);
                                }
                            }
                        }
                    }
                }

                struct result_type {
                    // fail if the check is not satisfied
                    result_type(const final_polynomial_check &component, std::uint32_t start_row_index) {
                    }

                    std::vector<std::reference_wrapper<var>> all_vars() {
                        return {};
                    }
                };

                template<typename ContainerType>
                final_polynomial_check(ContainerType witness, std::size_t power_, std::size_t lambda_) :
                    component_type(witness, {}, {}, get_manifest(power_, lambda_)), power(power_), lambda(lambda_),
                    rows_amount(get_rows_amount(witness.size(), power, lambda)) { };

                template<typename WitnessContainerType, typename ConstantContainerType,
                         typename PublicInputContainerType>
                final_polynomial_check(WitnessContainerType witness, ConstantContainerType constant,
                                       PublicInputContainerType public_input, std::size_t power_, std::size_t lambda_) :
                    component_type(witness, constant, public_input, get_manifest(power_, lambda_)), power(power_),
                    lambda(lambda_), rows_amount(get_rows_amount(witness.size(), power_, lambda_)) { };

                final_polynomial_check(
                    std::initializer_list<typename component_type::witness_container_type::value_type> witnesses,
                    std::initializer_list<typename component_type::constant_container_type::value_type> constants,
                    std::initializer_list<typename component_type::public_input_container_type::value_type>
                        public_inputs,
                    std::size_t power_, std::size_t lambda_) :
                    component_type(witnesses, constants, public_inputs, get_manifest(power_, lambda_)), power(power_),
                    lambda(lambda_), rows_amount(get_rows_amount(witnesses.size(), power, lambda)) { };
            };

            template<typename BlueprintFieldType>
            using plonk_final_polynomial_check =
                final_polynomial_check<crypto3::zk::snark::plonk_constraint_system<BlueprintFieldType>>;

            template<typename BlueprintFieldType>
            typename plonk_final_polynomial_check<BlueprintFieldType>::result_type generate_assignments(
                const plonk_final_polynomial_check<BlueprintFieldType> &component,
                assignment<crypto3::zk::snark::plonk_constraint_system<BlueprintFieldType>> &assignment,
                const typename plonk_final_polynomial_check<BlueprintFieldType>::input_type &instance_input,
                const std::size_t start_row_index) {
                using component_type = plonk_final_polynomial_check<BlueprintFieldType>;
                using var = typename component_type::var;
                component.assign_padding_zero(assignment, start_row_index);
                auto copy = [&](const var &destination, const var &source) {
                    assignment.witness(destination.index, destination.rotation) = var_value(assignment, source);
                };
                auto assign_intermediate = [&](std::size_t row, std::size_t x) {
                    auto read = [&](std::size_t column) { return assignment.witness(component.W(column), row); };
                    const auto [positive, negative] = component.evaluate_chunk(read, x);
                    assignment.witness(component.W(x + 3), row) = positive;
                    assignment.witness(component.W(x + 4), row) = negative;
                };
                component.wire_rows(instance_input, start_row_index, copy, assign_intermediate);
                return typename component_type::result_type(component, start_row_index);
            }

            template<typename BlueprintFieldType>
            typename plonk_final_polynomial_check<BlueprintFieldType>::result_type generate_circuit(
                const plonk_final_polynomial_check<BlueprintFieldType> &component,
                circuit<crypto3::zk::snark::plonk_constraint_system<BlueprintFieldType>> &bp,
                assignment<crypto3::zk::snark::plonk_constraint_system<BlueprintFieldType>> &assignment,
                const typename plonk_final_polynomial_check<BlueprintFieldType>::input_type &instance_input,
                const std::size_t start_row_index) {
                using component_type = plonk_final_polynomial_check<BlueprintFieldType>;
                using var = typename component_type::var;
                using constraint_type = typename component_type::constraint_type;

                component.assign_padding_zero(assignment, start_row_index);
                auto copy = [&](const var &destination, const var &source) {
                    bp.add_copy_constraint({destination, source});
                };
                component.wire_rows(instance_input, start_row_index, copy, [](std::size_t, std::size_t) { });

                const auto stride = component.point_stride(component.power);
                auto read = [&](std::size_t column) { return constraint_type(var(component.W(column), 0)); };
                std::vector<constraint_type> constraints;
                for (auto x = component.coefficient_count(component.power); x + stride <= component.witness_amount();
                     x += stride) {
                    const auto [positive, negative] = component.evaluate_chunk(read, x);
                    constraints.emplace_back(read(x + stride - 2) - positive);
                    constraints.emplace_back(read(x + stride - 1) - negative);
                }
                const auto selector = bp.add_gate(constraints);
                for (std::size_t r = 0; r < component.rows_amount; ++r) {
                    assignment.enable_selector(selector, start_row_index + r);
                }
                return typename component_type::result_type(component, start_row_index);
            }
        }    // namespace components
    }    // namespace blueprint
}    // namespace nil
