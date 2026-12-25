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

#ifndef CRYPTO3_BLUEPRINT_COMPONENTS_PLONK_VERIFIER_X_INDEX_HPP
#define CRYPTO3_BLUEPRINT_COMPONENTS_PLONK_VERIFIER_X_INDEX_HPP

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
            // Each row starts with an accumulator, then pairs of bits and updated accumulators.
            template<typename ArithmetizationType, typename FieldType, typename Layout = witness_layout::flexible>
            class x_index;

            template<typename BlueprintFieldType, typename Layout>
            class x_index<crypto3::zk::snark::plonk_constraint_system<BlueprintFieldType>, BlueprintFieldType, Layout>
                : public plonk_component<BlueprintFieldType> {
            public:
                using component_type = plonk_component<BlueprintFieldType>;
                using layout_type = Layout;

                using var = typename component_type::var;
                using manifest_type = plonk_component_manifest;
                using value_type = typename BlueprintFieldType::value_type;

                const std::size_t n;
                const value_type omega;

                class gate_manifest_type : public component_gate_manifest {
                    std::size_t blocks;

                public:
                    explicit gate_manifest_type(std::size_t witness_amount) : blocks(blocks_per_row(witness_amount)) {
                    }

                    bool operator<(const component_gate_manifest *other) const override {
                        return blocks < static_cast<const gate_manifest_type *>(other)->blocks;
                    }

                    std::uint32_t gates_amount() const override {
                        return x_index::gates_amount;
                    }
                };

                static gate_manifest get_gate_manifest(std::size_t witness_amount, std::size_t) {
                    return gate_manifest(gate_manifest_type(witness_amount));
                }

                static manifest_type get_manifest() {
                    return witness_layout::manifest<Layout>(3, 300, 2, true);
                }

                constexpr static std::size_t blocks_per_row(std::size_t witness_amount) {
                    const auto columns = witness_layout::columns<Layout>(witness_amount);
                    if (columns < 3) {
                        throw std::invalid_argument("x_index requires at least 3 witness columns");
                    }
                    return (columns - 1) / 2;
                }

                constexpr static std::size_t get_rows_amount(std::size_t witness_amount, std::size_t n) {
                    // Include the leading sign bit b0 in addition to the n input bits.
                    return n / blocks_per_row(witness_amount) + 1;
                }

                constexpr static const std::size_t gates_amount = 1;
                const std::size_t rows_amount = get_rows_amount(this->witness_amount(), n);

                struct input_type {
                    var x;
                    std::vector<var> b;

                    std::vector<std::reference_wrapper<var>> all_vars() {
                        std::vector<std::reference_wrapper<var>> result;
                        result.push_back(x);
                        for (std::size_t i = 0; i < b.size(); i++) {
                            result.push_back(b[i]);
                        }
                        return result;
                    }
                };

                void check_input(const input_type &input) const {
                    if (input.b.size() != n) {
                        throw std::invalid_argument("Wrong number of index bits");
                    }
                }

                struct result_type {
                    var b0;

                    result_type(const x_index &component, std::size_t start_row_index) {
                        b0 = var(component.W(1), start_row_index, false);
                    }

                    std::vector<std::reference_wrapper<var>> all_vars() {
                        return {b0};
                    }
                };

                template<typename ContainerType>
                explicit x_index(ContainerType witness, std::size_t _n, value_type _omega) :
                    component_type(witness, {0}, {}, get_manifest(), Layout {}), n(_n), omega(_omega) {};

                template<typename WitnessContainerType, typename ConstantContainerType,
                         typename PublicInputContainerType>
                x_index(WitnessContainerType witness, ConstantContainerType constant,
                        PublicInputContainerType public_input, std::size_t _n, value_type _omega) :
                    component_type(witness, constant, public_input, get_manifest(), Layout {}), n(_n), omega(_omega) {};

                x_index(std::initializer_list<typename component_type::witness_container_type::value_type> witnesses,
                        std::initializer_list<typename component_type::constant_container_type::value_type> constants,
                        std::initializer_list<typename component_type::public_input_container_type::value_type>
                            public_inputs,
                        std::size_t _n, value_type _omega) :
                    component_type(witnesses, constants, public_inputs, get_manifest(), Layout {}), n(_n),
                    omega(_omega) { };
            };

            template<typename BlueprintFieldType, typename Layout = witness_layout::flexible>
            using plonk_x_index =
                x_index<crypto3::zk::snark::plonk_constraint_system<BlueprintFieldType>, BlueprintFieldType, Layout>;

            template<typename BlueprintFieldType, typename Layout>
            typename plonk_x_index<BlueprintFieldType, Layout>::result_type generate_assignments(
                const plonk_x_index<BlueprintFieldType, Layout> &component,
                assignment<crypto3::zk::snark::plonk_constraint_system<BlueprintFieldType>> &assignment,
                const typename plonk_x_index<BlueprintFieldType, Layout>::input_type &instance_input,
                const std::uint32_t start_row_index) {
                using component_type = plonk_x_index<BlueprintFieldType, Layout>;
                using value_type = typename BlueprintFieldType::value_type;

                component.check_input(instance_input);
                const auto blocks = component_type::blocks_per_row(component.witness_amount());
                const auto x = var_value(assignment, instance_input.x);
                value_type tmp = 1;
                for (auto it = instance_input.b.rbegin(); it != instance_input.b.rend(); ++it) {
                    const auto b = var_value(assignment, *it);
                    tmp = tmp * tmp * (b + component.omega * (1 - b));
                }
                BOOST_ASSERT(tmp == x || tmp == -x);
                const value_type b0 = tmp == x ? 1 : 0;

                tmp = 1;
                for (std::size_t row = 0; row < component.rows_amount; ++row) {
                    assignment.constant(component.C(0), start_row_index + row) = component.omega;
                    assignment.witness(component.W(0), start_row_index + row) = tmp;
                    for (std::size_t block = 0; block < blocks; ++block) {
                        const auto i = row * blocks + block;
                        // The sign bit comes first, then input bits in reverse order. Pad with ones.
                        value_type bit = 1;
                        if (i == 0) {
                            bit = b0;
                        } else if (i <= component.n) {
                            bit = var_value(assignment, instance_input.b[component.n - i]);
                        }
                        tmp = tmp * tmp * (bit + (1 - bit) * component.omega);
                        assignment.witness(component.W(block * 2 + 1), start_row_index + row) = bit;
                        assignment.witness(component.W(block * 2 + 2), start_row_index + row) = tmp;
                    }
                }

                return typename component_type::result_type(component, start_row_index);
            }

            template<typename BlueprintFieldType, typename Layout>
            std::size_t
                generate_gates(const plonk_x_index<BlueprintFieldType, Layout> &component,
                               circuit<crypto3::zk::snark::plonk_constraint_system<BlueprintFieldType>> &bp,
                               assignment<crypto3::zk::snark::plonk_constraint_system<BlueprintFieldType>> &assignment,
                               const typename plonk_x_index<BlueprintFieldType, Layout>::input_type &instance_input) {
                using component_type = plonk_x_index<BlueprintFieldType, Layout>;
                using var = typename component_type::var;
                using constraint_type = crypto3::zk::snark::plonk_constraint<BlueprintFieldType>;

                component.check_input(instance_input);
                const auto blocks = component_type::blocks_per_row(component.witness_amount());

                std::vector<constraint_type> constraints;
                var omega = var(component.C(0), 0, true, var::column_type::constant);
                for (std::size_t block = 0; block < blocks; block++) {
                    var prev = var(component.W(block * 2), 0, true);
                    var b = var(component.W(block * 2 + 1), 0, true);
                    var next = var(component.W(block * 2 + 2), 0, true);
                    constraints.push_back(next - prev * prev * (b + omega - omega * b));
                }
                return bp.add_gate(constraints);
            }

            template<typename BlueprintFieldType, typename Layout>
            void generate_copy_constraints(
                const plonk_x_index<BlueprintFieldType, Layout> &component,
                circuit<crypto3::zk::snark::plonk_constraint_system<BlueprintFieldType>> &bp,
                assignment<crypto3::zk::snark::plonk_constraint_system<BlueprintFieldType>> &assignment,
                const typename plonk_x_index<BlueprintFieldType, Layout>::input_type &instance_input,
                const std::size_t start_row_index) {
                using component_type = plonk_x_index<BlueprintFieldType, Layout>;
                using var = typename component_type::var;

                const auto blocks = component_type::blocks_per_row(component.witness_amount());
                for (std::size_t row = 1; row < component.rows_amount; ++row) {
                    bp.add_copy_constraint({var(component.W(2 * blocks), start_row_index + row - 1, false),
                                            var(component.W(0), start_row_index + row, false)});
                }
                for (std::size_t i = 1; i <= component.n; ++i) {
                    bp.add_copy_constraint(
                        {instance_input.b[component.n - i],
                         var(component.W(2 * (i % blocks) + 1), start_row_index + i / blocks, false)});
                }
                bp.add_copy_constraint({instance_input.x, var(component.W(2 * (component.n % blocks) + 2),
                                                              start_row_index + component.n / blocks, false)});
            }

            template<typename BlueprintFieldType, typename Layout>
            typename plonk_x_index<BlueprintFieldType, Layout>::result_type generate_circuit(
                const plonk_x_index<BlueprintFieldType, Layout> &component,
                circuit<crypto3::zk::snark::plonk_constraint_system<BlueprintFieldType>> &bp,
                assignment<crypto3::zk::snark::plonk_constraint_system<BlueprintFieldType>> &assignment,
                const typename plonk_x_index<BlueprintFieldType, Layout>::input_type &instance_input,
                const std::size_t start_row_index) {
                using component_type = plonk_x_index<BlueprintFieldType, Layout>;

                std::size_t selector_index = generate_gates(component, bp, assignment, instance_input);
                assignment.enable_selector(selector_index, start_row_index,
                                           start_row_index + component.rows_amount - 1);
                generate_copy_constraints(component, bp, assignment, instance_input, start_row_index);

                return typename component_type::result_type(component, start_row_index);
            }
        }    // namespace components
    }    // namespace blueprint
}    // namespace nil

#endif    // CRYPTO3_BLUEPRINT_COMPONENTS_PLONK_VERIFIER_X_INDEX_HPP
