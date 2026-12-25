//---------------------------------------------------------------------------//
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
// @file Declaration of interfaces for FRI verification array swapping component.
//---------------------------------------------------------------------------//

#ifndef CRYPTO3_BLUEPRINT_COMPONENTS_PLONK_VERIFIER_CONSTANT_POW_HPP
#define CRYPTO3_BLUEPRINT_COMPONENTS_PLONK_VERIFIER_CONSTANT_POW_HPP

#include <algorithm>
#include <set>
#include <tuple>
#include <vector>

#include <nil/crypto3/zk/snark/arithmetization/plonk/constraint_system.hpp>

#include <nil/blueprint/blueprint/plonk/assignment.hpp>
#include <nil/blueprint/blueprint/plonk/circuit.hpp>
#include <nil/blueprint/component.hpp>
#include <nil/blueprint/manifest.hpp>

namespace nil {
    namespace blueprint {
        namespace components {
            // The first two columns hold x and the incoming accumulator. Each remaining column
            // consumes one base-four digit of the constant exponent, most significant digit first.
            template<typename ArithmetizationType, typename FieldType, typename Layout = witness_layout::flexible>
            class constant_pow;

            template<typename BlueprintFieldType, typename Layout>
            class constant_pow<crypto3::zk::snark::plonk_constraint_system<BlueprintFieldType>, BlueprintFieldType,
                               Layout> : public plonk_component<BlueprintFieldType> {
            public:
                using layout_type = Layout;
                using component_type = plonk_component<BlueprintFieldType>;

                using var = typename component_type::var;
                using manifest_type = plonk_component_manifest;

                typename BlueprintFieldType::integral_type pow;
                std::vector<std::size_t> four_chunks;

                static std::vector<std::size_t> base_four_digits(typename BlueprintFieldType::integral_type pow) {
                    std::vector<std::size_t> result;
                    do {
                        result.push_back(std::size_t(pow % 4));
                        pow /= 4;
                    } while (pow > 0);
                    std::reverse(result.begin(), result.end());
                    return result;
                }

                static std::size_t digits_per_row(std::size_t witness_amount) {
                    const auto width = witness_layout::columns<Layout>(witness_amount);
                    if (width < 5) {
                        throw std::invalid_argument("Constant exponentiation requires at least five witnesses");
                    }
                    return width - 2;
                }

                class gate_manifest_type : public component_gate_manifest {
                    std::size_t _witness_amount;
                    typename BlueprintFieldType::integral_type _pow;

                public:
                    gate_manifest_type(std::size_t witness_amount, typename BlueprintFieldType::integral_type pow) :
                        _witness_amount(witness_amount), _pow(pow) { };

                    bool operator<(const component_gate_manifest *other) const override {
                        const auto &rhs = *static_cast<const gate_manifest_type *>(other);
                        return std::tie(_witness_amount, _pow) < std::tie(rhs._witness_amount, rhs._pow);
                    }

                    std::uint32_t gates_amount() const override {
                        const auto capacity = digits_per_row(_witness_amount);
                        const auto digits = base_four_digits(_pow);
                        // Only the first gate initializes the accumulator. Other rows reuse identical gates.
                        std::set<std::vector<std::size_t>> chunks;
                        for (std::size_t i = capacity; i < digits.size(); i += capacity) {
                            chunks.emplace(digits.begin() + i, digits.begin() + std::min(i + capacity, digits.size()));
                        }
                        return 1 + chunks.size();
                    }
                };

                static gate_manifest get_gate_manifest(std::size_t witness_amount,
                                                       typename BlueprintFieldType::integral_type pow) {
                    return gate_manifest(gate_manifest_type(witness_layout::columns<Layout>(witness_amount), pow));
                }

                static manifest_type get_manifest() {
                    return witness_layout::manifest<Layout>(5, 300);
                }

                static std::size_t get_rows_amount(std::size_t witness_amount,
                                                   typename BlueprintFieldType::integral_type pow) {
                    const auto digits = base_four_digits(pow).size();
                    return 1 + (digits - 1) / digits_per_row(witness_amount);
                }

                const std::size_t rows_amount = 1 + (four_chunks.size() - 1) / digits_per_row(this->witness_amount());

                struct input_type {
                    var x;

                    std::vector<std::reference_wrapper<var>> all_vars() {
                        std::vector<std::reference_wrapper<var>> result;
                        result.push_back(x);
                        return result;
                    }
                };

                struct result_type {
                    var y;

                    result_type(const constant_pow &component, std::size_t start_row_index) {
                        // TODO define output var
                        const auto witness_amount = component.witness_amount();
                        const auto last_column_id =
                            2 + (component.four_chunks.size() - 1) % digits_per_row(witness_amount);
                        y = var(component.W(last_column_id), start_row_index + component.rows_amount - 1, false);
                    }

                    std::vector<std::reference_wrapper<var>> all_vars() {
                        std::vector<std::reference_wrapper<var>> result;
                        result.push_back(y);
                        return result;
                    }
                };

                template<typename ContainerType>
                explicit constant_pow(ContainerType witness, typename BlueprintFieldType::integral_type _pow) :
                    component_type(witness, {}, {}, get_manifest(), Layout {}), pow(_pow),
                    four_chunks(base_four_digits(_pow)) {
                }

                template<typename WitnessContainerType, typename ConstantContainerType,
                         typename PublicInputContainerType>
                constant_pow(WitnessContainerType witness, ConstantContainerType constant,
                             PublicInputContainerType public_input, typename BlueprintFieldType::integral_type _pow) :
                    component_type(witness, constant, public_input, get_manifest(), Layout {}), pow(_pow),
                    four_chunks(base_four_digits(_pow)) {
                }

                constant_pow(std::initializer_list<typename component_type::witness_container_type::value_type>
                                 witnesses,
                             std::initializer_list<typename component_type::constant_container_type::value_type>
                                 constants,
                             std::initializer_list<typename component_type::public_input_container_type::value_type>
                                 public_inputs,
                             typename BlueprintFieldType::integral_type _pow) :
                    component_type(witnesses, constants, public_inputs, get_manifest(), Layout {}), pow(_pow),
                    four_chunks(base_four_digits(_pow)) {
                }
            };

            template<typename BlueprintFieldType, typename Layout = witness_layout::flexible>
            using plonk_constant_pow = constant_pow<crypto3::zk::snark::plonk_constraint_system<BlueprintFieldType>,
                                                    BlueprintFieldType, Layout>;

            template<typename BlueprintFieldType, typename Layout>
            typename plonk_constant_pow<BlueprintFieldType, Layout>::result_type generate_assignments(
                const plonk_constant_pow<BlueprintFieldType, Layout> &component,
                assignment<crypto3::zk::snark::plonk_constraint_system<BlueprintFieldType>> &assignment,
                const typename plonk_constant_pow<BlueprintFieldType, Layout>::input_type &instance_input,
                const std::uint32_t start_row_index) {
                using component_type = plonk_constant_pow<BlueprintFieldType, Layout>;
                using value_type = typename BlueprintFieldType::value_type;

                const std::size_t witness_amount = component.witness_amount();
                const std::size_t rows_amount = component.rows_amount;
                const auto &four_chunks = component.four_chunks;
                auto x = var_value(assignment, instance_input.x);

                std::size_t cur = 0;
                value_type cur_val = 1;
                for (std::size_t row = 0; row < rows_amount; row++) {
                    assignment.witness(component.W(0), start_row_index + row) = x;
                    assignment.witness(component.W(1), start_row_index + row) = cur_val;
                    for (std::size_t cell = 2; cell < witness_amount; cell++) {
                        if (cur < four_chunks.size()) {
                            cur_val = cur_val.pow(4) * x.pow(four_chunks[cur]);
                            assignment.witness(component.W(cell), start_row_index + row) = cur_val;
                            cur++;
                        } else {
                            assignment.witness(component.W(cell), start_row_index + row) = 0;
                        }
                    }
                }

                return typename component_type::result_type(component, start_row_index);
            }

            template<typename BlueprintFieldType, typename Layout>
            std::vector<std::size_t> generate_gates(
                const plonk_constant_pow<BlueprintFieldType, Layout> &component,
                circuit<crypto3::zk::snark::plonk_constraint_system<BlueprintFieldType>> &bp,
                assignment<crypto3::zk::snark::plonk_constraint_system<BlueprintFieldType>> &assignment,
                const typename plonk_constant_pow<BlueprintFieldType, Layout>::input_type &instance_input) {
                using component_type = plonk_constant_pow<BlueprintFieldType, Layout>;
                using var = typename component_type::var;
                using constraint_type = crypto3::zk::snark::plonk_constraint<BlueprintFieldType>;

                std::vector<std::size_t> selectors;
                const std::size_t witness_amount = component.witness_amount();
                const auto &four_chunks = component.four_chunks;

                std::size_t cur = 0;
                for (std::size_t row = 0; row < component.rows_amount; row++) {
                    std::vector<constraint_type> constraints;
                    if (row == 0) {
                        constraints.emplace_back(var(component.W(1), 0, true) - 1);
                    }
                    var x_var = var(component.W(0), 0, true);

                    for (std::size_t cell = 2; cell < witness_amount; cell++) {
                        if (cur < four_chunks.size()) {
                            constraints.push_back(var(component.W(cell), 0, true) -
                                                  var(component.W(cell - 1), 0, true).pow(4) *
                                                      x_var.pow(four_chunks[cur]));
                            cur++;
                        } else {
                            break;
                        }
                    }
                    selectors.push_back(bp.add_gate(constraints));
                }
                return selectors;
            }

            template<typename BlueprintFieldType, typename Layout>
            void generate_copy_constraints(
                const plonk_constant_pow<BlueprintFieldType, Layout> &component,
                circuit<crypto3::zk::snark::plonk_constraint_system<BlueprintFieldType>> &bp,
                assignment<crypto3::zk::snark::plonk_constraint_system<BlueprintFieldType>> &assignment,
                const typename plonk_constant_pow<BlueprintFieldType, Layout>::input_type &instance_input,
                const std::size_t start_row_index) {
                using component_type = plonk_constant_pow<BlueprintFieldType, Layout>;
                using var = typename component_type::var;

                // Input variable
                for (std::size_t row = 0; row < component.rows_amount; row++) {
                    bp.add_copy_constraint({instance_input.x, var(component.W(0), start_row_index + row, false)});
                    if (row != 0) {
                        bp.add_copy_constraint(
                            {var(component.W(1), start_row_index + row, false),
                             var(component.W(component.witness_amount() - 1), start_row_index + row - 1, false)});
                    }
                }
            }

            template<typename BlueprintFieldType, typename Layout>
            typename plonk_constant_pow<BlueprintFieldType, Layout>::result_type generate_circuit(
                const plonk_constant_pow<BlueprintFieldType, Layout> &component,
                circuit<crypto3::zk::snark::plonk_constraint_system<BlueprintFieldType>> &bp,
                assignment<crypto3::zk::snark::plonk_constraint_system<BlueprintFieldType>> &assignment,
                const typename plonk_constant_pow<BlueprintFieldType, Layout>::input_type &instance_input,
                const std::size_t start_row_index) {
                using component_type = plonk_constant_pow<BlueprintFieldType, Layout>;

                auto selector_indices = generate_gates(component, bp, assignment, instance_input);
                for (std::size_t i = 0; i < selector_indices.size(); i++) {
                    assignment.enable_selector(selector_indices[i], start_row_index + i);
                }
                generate_copy_constraints(component, bp, assignment, instance_input, start_row_index);

                return typename component_type::result_type(component, start_row_index);
            }
        }    // namespace components
    }    // namespace blueprint
}    // namespace nil

#endif    // CRYPTO3_BLUEPRINT_COMPONENTS_PLONK_VERIFIER_CONSTANT_POW_HPP
