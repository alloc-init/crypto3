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

#ifndef CRYPTO3_BLUEPRINT_COMPONENTS_PLONK_VERIFIER_COLINEAR_CHECKS_HPP
#define CRYPTO3_BLUEPRINT_COMPONENTS_PLONK_VERIFIER_COLINEAR_CHECKS_HPP

#include <cstddef>
#include <cstdint>
#include <functional>
#include <initializer_list>
#include <stdexcept>
#include <vector>

#include <nil/crypto3/zk/snark/arithmetization/plonk/constraint_system.hpp>

#include <nil/blueprint/blueprint/plonk/assignment.hpp>
#include <nil/blueprint/blueprint/plonk/circuit.hpp>
#include <nil/blueprint/component.hpp>
#include <nil/blueprint/manifest.hpp>

namespace nil {
    namespace blueprint {
        namespace components {
            // Each FRI fold appends alpha and the next (x, b, y0, y1) to the current state.
            template<typename ArithmetizationType, typename FieldType, typename Layout = witness_layout::flexible>
            class colinear_checks;

            template<typename BlueprintFieldType, typename Layout>
            class colinear_checks<crypto3::zk::snark::plonk_constraint_system<BlueprintFieldType>, BlueprintFieldType,
                                  Layout> : public plonk_component<BlueprintFieldType> {
            public:
                using component_type = plonk_component<BlueprintFieldType>;
                using layout_type = Layout;

                using var = typename component_type::var;
                using manifest_type = plonk_component_manifest;
                using value_type = typename BlueprintFieldType::value_type;

                const std::size_t r;

                class gate_manifest_type : public component_gate_manifest {
                    std::size_t blocks;

                public:
                    explicit gate_manifest_type(std::size_t witness_amount) : blocks(blocks_per_row(witness_amount)) {
                    }

                    bool operator<(const component_gate_manifest *other) const override {
                        return blocks < static_cast<const gate_manifest_type *>(other)->blocks;
                    }

                    std::uint32_t gates_amount() const override {
                        return colinear_checks::gates_amount;
                    }
                };

                static gate_manifest get_gate_manifest(std::size_t witness_amount, std::size_t r) {
                    const gate_manifest_type gate(witness_amount);
                    return r == 0 ? gate_manifest() : gate_manifest(gate);
                }

                static manifest_type get_manifest() {
                    return witness_layout::manifest<Layout>(9, 300, 5);
                }

                constexpr static std::size_t blocks_per_row(std::size_t witness_amount) {
                    const auto columns = witness_layout::columns<Layout>(witness_amount);
                    if (columns < 9) {
                        throw std::invalid_argument("colinear_checks requires at least 9 witness columns");
                    }
                    return (columns - 4) / 5;
                }

                constexpr static std::size_t get_rows_amount(std::size_t witness_amount, std::size_t r) {
                    const auto blocks = blocks_per_row(witness_amount);
                    return r / blocks + (r % blocks != 0);
                }

                constexpr static const std::size_t gates_amount = 1;
                const std::size_t rows_amount = get_rows_amount(this->witness_amount(), r);

                struct input_type {
                    var x;                      // first challenge x
                    std::vector<var> ys;        // array of pairs of elements r+1 pairs
                    std::vector<var> bs;        // array of r+1 signs
                    std::vector<var> alphas;    // array size r

                    explicit input_type(std::size_t r) {
                        ys.reserve(2 * (r + 1));
                        bs.reserve(r + 1);
                        alphas.reserve(r);
                    }

                    std::vector<std::reference_wrapper<var>> all_vars() {
                        std::vector<std::reference_wrapper<var>> result;
                        BOOST_ASSERT(ys.size() == bs.size() * 2);
                        BOOST_ASSERT(alphas.size() + 1 == bs.size());
                        result.push_back(x);

                        for (std::size_t i = 0; i < ys.size(); i++) {
                            result.push_back(ys[i]);
                        }
                        for (std::size_t i = 0; i < bs.size(); i++) {
                            result.push_back(bs[i]);
                        }
                        for (std::size_t i = 0; i < alphas.size(); i++) {
                            result.push_back(alphas[i]);
                        }
                        return result;
                    }
                };

                void check_input(const input_type &input) const {
                    if (input.alphas.size() != r || input.bs.size() != r + 1 || input.ys.size() != 2 * (r + 1)) {
                        throw std::invalid_argument("Invalid number of colinearity check inputs");
                    }
                }

                struct result_type {
                    result_type(const colinear_checks &component, std::size_t start_row_index) {
                    }

                    std::vector<std::reference_wrapper<var>> all_vars() {
                        return {};
                    }
                };

                template<typename ContainerType>
                explicit colinear_checks(ContainerType witness, std::size_t _r) :
                    component_type(witness, {}, {}, get_manifest(), Layout {}), r(_r) {};

                template<typename WitnessContainerType, typename ConstantContainerType,
                         typename PublicInputContainerType>
                colinear_checks(WitnessContainerType witness, ConstantContainerType constant,
                                PublicInputContainerType public_input, std::size_t _r) :
                    component_type(witness, constant, public_input, get_manifest(), Layout {}), r(_r) {};

                colinear_checks(std::initializer_list<typename component_type::witness_container_type::value_type>
                                    witnesses,
                                std::initializer_list<typename component_type::constant_container_type::value_type>
                                    constants,
                                std::initializer_list<typename component_type::public_input_container_type::value_type>
                                    public_inputs,
                                std::size_t _r) :
                    component_type(witnesses, constants, public_inputs, get_manifest(), Layout {}), r(_r) { };
            };

            template<typename BlueprintFieldType, typename Layout = witness_layout::flexible>
            using plonk_colinear_checks =
                colinear_checks<crypto3::zk::snark::plonk_constraint_system<BlueprintFieldType>, BlueprintFieldType,
                                Layout>;

            template<typename BlueprintFieldType, typename Layout>
            typename plonk_colinear_checks<BlueprintFieldType, Layout>::result_type generate_assignments(
                const plonk_colinear_checks<BlueprintFieldType, Layout> &component,
                assignment<crypto3::zk::snark::plonk_constraint_system<BlueprintFieldType>> &assignment,
                const typename plonk_colinear_checks<BlueprintFieldType, Layout>::input_type &instance_input,
                const std::uint32_t start_row_index) {
                component.check_input(instance_input);

                using component_type = plonk_colinear_checks<BlueprintFieldType, Layout>;
                using value_type = typename BlueprintFieldType::value_type;

                const auto blocks = component_type::blocks_per_row(component.witness_amount());
                value_type x = var_value(assignment, instance_input.x);
                for (std::size_t row = 0; row < component.rows_amount; ++row) {
                    const auto index = start_row_index + row;
                    for (std::size_t block = 0; block <= blocks; ++block) {
                        const auto i = row * blocks + block;
                        const auto offset = 5 * block;
                        assignment.witness(component.W(offset), index) = x;
                        if (i <= component.r) {
                            assignment.witness(component.W(offset + 1), index) =
                                var_value(assignment, instance_input.bs[i]);
                            assignment.witness(component.W(offset + 2), index) =
                                var_value(assignment, instance_input.ys[2 * i]);
                            assignment.witness(component.W(offset + 3), index) =
                                var_value(assignment, instance_input.ys[2 * i + 1]);
                        } else {
                            // A zero challenge folds the previous pair to its average.
                            const auto y0 = assignment.witness(component.W(offset - 3), index);
                            const auto y1 = assignment.witness(component.W(offset - 2), index);
                            assignment.witness(component.W(offset + 1), index) = 0;
                            assignment.witness(component.W(offset + 2), index) = 0;
                            assignment.witness(component.W(offset + 3), index) = (y0 + y1) * value_type(2).inversed();
                        }
                        // The last state is shared with the next row.
                        if (block < blocks) {
                            assignment.witness(component.W(offset + 4), index) =
                                i < component.r ? var_value(assignment, instance_input.alphas[i]) : value_type(0);
                            x = x * x;
                        }
                    }
                }

                return typename component_type::result_type(component, start_row_index);
            }

            template<typename BlueprintFieldType, typename Layout>
            std::size_t generate_gates(
                const plonk_colinear_checks<BlueprintFieldType, Layout> &component,
                circuit<crypto3::zk::snark::plonk_constraint_system<BlueprintFieldType>> &bp,
                assignment<crypto3::zk::snark::plonk_constraint_system<BlueprintFieldType>> &assignment,
                const typename plonk_colinear_checks<BlueprintFieldType, Layout>::input_type &instance_input) {
                using component_type = plonk_colinear_checks<BlueprintFieldType, Layout>;
                using var = typename component_type::var;
                using constraint_type = crypto3::zk::snark::plonk_constraint<BlueprintFieldType>;

                std::vector<constraint_type> constraints;
                const auto blocks = component_type::blocks_per_row(component.witness_amount());
                for (std::size_t block = 0; block < blocks; ++block) {
                    var x = var(component.W(block * 5), 0, true);
                    var b = var(component.W(block * 5 + 1), 0, true);
                    var y0_var = var(component.W(block * 5 + 2), 0, true);
                    var y1_var = var(component.W(block * 5 + 3), 0, true);
                    var alpha = var(component.W(block * 5 + 4), 0, true);

                    auto s = 2 * b * x - x;
                    auto left = ((alpha + s) * y0_var - (alpha - s) * y1_var);

                    var x_next = var(component.W(block * 5 + 5), 0, true);
                    var b_next = var(component.W(block * 5 + 6), 0, true);
                    var y0_next = var(component.W(block * 5 + 7), 0, true);
                    var y1_next = var(component.W(block * 5 + 8), 0, true);

                    auto right = (b_next * y0_next + (1 - b_next) * y1_next) * 2 * s;

                    constraints.emplace_back(x_next - x * x);
                    constraints.emplace_back(left - right);
                }
                return bp.add_gate(constraints);
            }

            template<typename BlueprintFieldType, typename Layout>
            void generate_copy_constraints(
                const plonk_colinear_checks<BlueprintFieldType, Layout> &component,
                circuit<crypto3::zk::snark::plonk_constraint_system<BlueprintFieldType>> &bp,
                assignment<crypto3::zk::snark::plonk_constraint_system<BlueprintFieldType>> &assignment,
                const typename plonk_colinear_checks<BlueprintFieldType, Layout>::input_type &instance_input,
                const std::size_t start_row_index) {
                using component_type = plonk_colinear_checks<BlueprintFieldType, Layout>;
                using var = typename component_type::var;
                const auto blocks = component_type::blocks_per_row(component.witness_amount());
                for (std::size_t row = 0; row < component.rows_amount; ++row) {
                    const auto index = start_row_index + row;
                    const auto x = row == 0 ? instance_input.x : var(component.W(5 * blocks), index - 1, false);
                    bp.add_copy_constraint({x, var(component.W(0), index, false)});
                    for (std::size_t block = 0; block <= blocks; ++block) {
                        const auto i = row * blocks + block;
                        if (i > component.r) {
                            break;
                        }
                        const auto offset = 5 * block;
                        bp.add_copy_constraint({instance_input.bs[i], var(component.W(offset + 1), index, false)});
                        bp.add_copy_constraint({instance_input.ys[2 * i], var(component.W(offset + 2), index, false)});
                        bp.add_copy_constraint(
                            {instance_input.ys[2 * i + 1], var(component.W(offset + 3), index, false)});
                        if (block < blocks && i < component.r) {
                            bp.add_copy_constraint(
                                {instance_input.alphas[i], var(component.W(offset + 4), index, false)});
                        }
                    }
                }
            }

            template<typename BlueprintFieldType, typename Layout>
            typename plonk_colinear_checks<BlueprintFieldType, Layout>::result_type generate_circuit(
                const plonk_colinear_checks<BlueprintFieldType, Layout> &component,
                circuit<crypto3::zk::snark::plonk_constraint_system<BlueprintFieldType>> &bp,
                assignment<crypto3::zk::snark::plonk_constraint_system<BlueprintFieldType>> &assignment,
                const typename plonk_colinear_checks<BlueprintFieldType, Layout>::input_type &instance_input,
                const std::size_t start_row_index) {
                component.check_input(instance_input);

                using component_type = plonk_colinear_checks<BlueprintFieldType, Layout>;

                if (component.rows_amount == 0) {
                    return typename component_type::result_type(component, start_row_index);
                }
                std::size_t selector_index = generate_gates(component, bp, assignment, instance_input);
                assignment.enable_selector(selector_index, start_row_index,
                                           start_row_index + component.rows_amount - 1);
                generate_copy_constraints(component, bp, assignment, instance_input, start_row_index);

                return typename component_type::result_type(component, start_row_index);
            }
        }    // namespace components
    }    // namespace blueprint
}    // namespace nil

#endif    // CRYPTO3_BLUEPRINT_COMPONENTS_PLONK_VERIFIER_COLINEAR_CHECKS_HPP
