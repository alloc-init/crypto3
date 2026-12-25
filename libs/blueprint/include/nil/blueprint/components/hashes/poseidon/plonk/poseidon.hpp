//---------------------------------------------------------------------------//
// Copyright (c) 2021-2022 Mikhail Komarov <nemo@nil.foundation>
// Copyright (c) 2021-2022 Nikita Kaskov <nbering@nil.foundation>
// Copyright (c) 2022 Alisa Cherniaeva <a.cherniaeva@nil.foundation>
// Copyright (c) 2023 Alexey Yashunsky <a.yashunsky@nil.foundation>
// Copyright (c) 2023 Dmitrii Tabalin <d.tabalin@nil.foundation>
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

#ifndef CRYPTO3_BLUEPRINT_PLONK_POSEIDON_HPP
#define CRYPTO3_BLUEPRINT_PLONK_POSEIDON_HPP

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <initializer_list>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

#include <nil/blueprint/blueprint/plonk/assignment.hpp>
#include <nil/blueprint/blueprint/plonk/circuit.hpp>
#include <nil/blueprint/component.hpp>
#include <nil/blueprint/components/hashes/poseidon/plonk/poseidon_constants.hpp>

namespace nil::blueprint::components {
    template<typename ArithmetizationType, typename FieldType, typename Layout = witness_layout::fixed<15>>
    class poseidon;

    // Pasta Poseidon stores the input and each successive three-word state in row order.
    template<typename BlueprintFieldType, typename FieldType, typename Layout>
    class poseidon<crypto3::zk::snark::plonk_constraint_system<BlueprintFieldType>, FieldType, Layout>
        : public plonk_component<BlueprintFieldType> {
    public:
        using component_type = plonk_component<BlueprintFieldType>;
        using layout_type = Layout;
        using var = typename component_type::var;
        using manifest_type = plonk_component_manifest;

        static constexpr std::size_t state_size = 3;
        static constexpr std::size_t rounds_amount = 55;
        static constexpr std::size_t sbox_alpha = 7;
        static constexpr std::size_t rate = 2;
        static constexpr std::size_t constraints_amount = rounds_amount * state_size;
        static constexpr std::size_t cells_amount = (rounds_amount + 1) * state_size;
        using constants = detail::poseidon_constants<FieldType, state_size, rounds_amount>;
        static constexpr const auto &mds = constants::mds;
        static constexpr const auto &round_constant = constants::round_constant;

        static constexpr auto mds_constants() {
            return mds;
        }

        // Each gate advances one row of rounds. Its last state may occupy the
        // first three columns of the next row, with no extra copy constraints.
        static constexpr std::size_t states_per_row(std::size_t witnesses) {
            if constexpr (Layout::is_fixed) {
                static_assert(Layout::witness_columns % state_size == 0 && Layout::witness_columns <= cells_amount);
                return Layout::witness_columns / state_size;
            } else {
                if (witnesses < state_size) {
                    throw std::invalid_argument("Poseidon needs at least three witness columns");
                }
                return std::min(witnesses, cells_amount) / state_size;
            }
        }

        static constexpr std::size_t get_rows_amount(std::size_t witnesses) {
            return rounds_amount / states_per_row(witnesses) + 1;
        }

        static constexpr std::size_t get_gates_amount(std::size_t witnesses) {
            return (rounds_amount - 1) / states_per_row(witnesses) + 1;
        }

        // Fixed layouts expose their compile-time counts. Query the actual witness count for dynamic layouts.
        static constexpr std::size_t rounds_per_row = Layout::is_fixed ? states_per_row(0) : std::dynamic_extent;
        static constexpr std::size_t gates_amount = Layout::is_fixed ? get_gates_amount(0) : std::dynamic_extent;

        const std::size_t row_capacity = states_per_row(this->witness_amount());
        const std::size_t rows_amount = get_rows_amount(this->witness_amount());
        const std::string component_name = "poseidon hash";

        class gate_manifest_type : public component_gate_manifest {
            std::size_t witnesses;

        public:
            gate_manifest_type()
                requires(Layout::is_fixed)
                : witnesses(Layout::witness_columns) {
            }

            explicit gate_manifest_type(std::size_t witnesses) : witnesses(witnesses) {
            }

            bool operator<(const component_gate_manifest *other) const override {
                return states_per_row(witnesses) <
                       states_per_row(static_cast<const gate_manifest_type *>(other)->witnesses);
            }

            std::uint32_t gates_amount() const override {
                return get_gates_amount(witnesses);
            }
        };

        static gate_manifest get_gate_manifest(std::size_t witnesses) {
            return gate_manifest(gate_manifest_type(witnesses));
        }

        static manifest_type get_manifest() {
            return witness_layout::manifest<Layout>(state_size, cells_amount + state_size, state_size);
        }

        struct input_type {
            std::array<var, state_size> input_state;

            std::vector<std::reference_wrapper<var>> all_vars() {
                return {input_state[0], input_state[1], input_state[2]};
            }
        };

        struct result_type {
            std::array<var, state_size> output_state {};

            result_type() = default;

            result_type(const poseidon &component, std::size_t start_row) {
                const auto row = start_row + component.rows_amount - 1;
                for (std::size_t i = 0; i < state_size; ++i) {
                    output_state[i] = var(component.column(rounds_amount, i), row, false);
                }
            }

            std::vector<std::reference_wrapper<var>> all_vars() {
                return {output_state[0], output_state[1], output_state[2]};
            }
        };

        std::size_t column(std::size_t state, std::size_t lane) const {
            return this->W((state % row_capacity) * state_size + lane);
        }

        // The same round expression generates assignment values and gate constraints.
        template<typename Word>
        static auto apply_round(const std::array<Word, state_size> &state, std::size_t round) {
            const auto x = state[0].pow(sbox_alpha);
            const auto y = state[1].pow(sbox_alpha);
            const auto z = state[2].pow(sbox_alpha);
            const auto mix = [&](std::size_t i) {
                return x * mds[i][0] + y * mds[i][1] + z * mds[i][2] + round_constant[round][i];
            };
            return std::array {mix(0), mix(1), mix(2)};
        }

        template<typename Witnesses>
        explicit poseidon(Witnesses witness) :
            component_type(witness, std::array<std::uint32_t, 0> {}, std::array<std::uint32_t, 0> {}, get_manifest(), Layout {}) {
        }

        template<typename Witnesses, typename Constants, typename PublicInputs>
        poseidon(Witnesses witness, Constants constant, PublicInputs public_input) :
            component_type(witness, constant, public_input, get_manifest(), Layout {}) {
        }

        poseidon(std::initializer_list<std::uint32_t> witnesses, std::initializer_list<std::uint32_t> constants,
                 std::initializer_list<std::uint32_t> public_inputs) :
            component_type(witnesses, constants, public_inputs, get_manifest(), Layout {}) {
        }
    };

    template<typename BlueprintFieldType, typename FieldType, typename Layout = witness_layout::fixed<15>>
    using plonk_poseidon = poseidon<crypto3::zk::snark::plonk_constraint_system<BlueprintFieldType>, FieldType, Layout>;

    template<typename Field, typename FieldType, typename Layout>
    typename plonk_poseidon<Field, FieldType, Layout>::result_type
        generate_assignments(const plonk_poseidon<Field, FieldType, Layout> &component,
                             assignment<crypto3::zk::snark::plonk_constraint_system<Field>> &assignment,
                             const typename plonk_poseidon<Field, FieldType, Layout>::input_type &input,
                             std::size_t start_row) {
        using component_type = plonk_poseidon<Field, FieldType, Layout>;
        std::array<typename Field::value_type, component_type::state_size> state;
        for (std::size_t i = 0; i < state.size(); ++i) {
            state[i] = var_value(assignment, input.input_state[i]);
            assignment.witness(component.column(0, i), start_row) = state[i];
        }
        for (std::size_t round = 0; round < component_type::rounds_amount; ++round) {
            state = component_type::apply_round(state, round);
            const auto row = start_row + (round + 1) / component.row_capacity;
            for (std::size_t i = 0; i < state.size(); ++i) {
                assignment.witness(component.column(round + 1, i), row) = state[i];
            }
        }
        return {component, start_row};
    }

    template<typename Field, typename FieldType, typename Layout>
    auto generate_gates(const plonk_poseidon<Field, FieldType, Layout> &component,
                        circuit<crypto3::zk::snark::plonk_constraint_system<Field>> &bp,
                        assignment<crypto3::zk::snark::plonk_constraint_system<Field>> &,
                        const typename plonk_poseidon<Field, FieldType, Layout>::input_type &) {
        using component_type = plonk_poseidon<Field, FieldType, Layout>;
        using var = typename component_type::var;
        auto selectors = [&] {
            if constexpr (Layout::is_fixed) {
                return std::array<std::size_t, component_type::gates_amount> {};
            } else {
                return std::vector<std::size_t>(component_type::get_gates_amount(component.witness_amount()));
            }
        }();
        for (std::size_t row = 0; row < selectors.size(); ++row) {
            const auto first = row * component.row_capacity;
            std::vector<crypto3::zk::snark::plonk_constraint<Field>> constraints;
            const auto end = std::min(first + component.row_capacity, component_type::rounds_amount);
            for (std::size_t round = first; round < end; ++round) {
                std::array<var, component_type::state_size> state;
                for (std::size_t i = 0; i < state.size(); ++i) {
                    state[i] = var(component.column(round, i), 0, true);
                }
                const auto next = component_type::apply_round(state, round);
                const int rotation = round + 1 == first + component.row_capacity ? 1 : 0;
                for (std::size_t i = 0; i < state.size(); ++i) {
                    constraints.emplace_back(var(component.column(round + 1, i), rotation, true) - next[i]);
                }
            }
            selectors[row] = bp.add_gate(constraints);
        }
        return selectors;
    }

    template<typename Field, typename FieldType, typename Layout>
    void generate_copy_constraints(const plonk_poseidon<Field, FieldType, Layout> &component,
                                   circuit<crypto3::zk::snark::plonk_constraint_system<Field>> &bp,
                                   assignment<crypto3::zk::snark::plonk_constraint_system<Field>> &,
                                   const typename plonk_poseidon<Field, FieldType, Layout>::input_type &input,
                                   std::size_t start_row) {
        using var = typename plonk_poseidon<Field, FieldType, Layout>::var;
        for (std::size_t i = 0; i < input.input_state.size(); ++i) {
            bp.add_copy_constraint({var(component.column(0, i), start_row, false), input.input_state[i]});
        }
    }

    template<typename Field, typename FieldType, typename Layout>
    typename plonk_poseidon<Field, FieldType, Layout>::result_type
        generate_circuit(const plonk_poseidon<Field, FieldType, Layout> &component,
                         circuit<crypto3::zk::snark::plonk_constraint_system<Field>> &bp,
                         assignment<crypto3::zk::snark::plonk_constraint_system<Field>> &assignment,
                         const typename plonk_poseidon<Field, FieldType, Layout>::input_type &input,
                         std::size_t start_row) {
        const auto selectors = generate_gates(component, bp, assignment, input);
        for (std::size_t row = 0; row < selectors.size(); ++row) {
            assignment.enable_selector(selectors[row], start_row + row);
        }
        generate_copy_constraints(component, bp, assignment, input, start_row);
        return {component, start_row};
    }
}    // namespace nil::blueprint::components

#endif    // CRYPTO3_BLUEPRINT_PLONK_POSEIDON_HPP
