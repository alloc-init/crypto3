//---------------------------------------------------------------------------//
// Copyright (c) 2024 Elena Tatuzova <e.tatuzova@nil.foundation>
// Copyright (c) 2024 Valeh Farzaliyev <estoniaa@nil.foundation>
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

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <initializer_list>
#include <stdexcept>
#include <tuple>
#include <type_traits>
#include <utility>
#include <vector>

#include <nil/blueprint/blueprint/plonk/assignment.hpp>
#include <nil/blueprint/blueprint/plonk/circuit.hpp>
#include <nil/blueprint/component.hpp>

namespace nil::blueprint::components {
    // Each independent operation occupies a complete group of consecutive
    // columns, with its operands followed by the result.
    template<typename Arithmetization, typename Field, typename Operation, typename Layout>
    class batch_arithmetic;

    template<typename Field, typename Operation, typename Layout>
    class batch_arithmetic<crypto3::zk::snark::plonk_constraint_system<Field>, Field, Operation, Layout>
        : public plonk_component<Field> {
    public:
        using component_type = plonk_component<Field>;
        using layout_type = Layout;
        using var = typename component_type::var;
        using manifest_type = plonk_component_manifest;
        static constexpr std::size_t arity = std::is_same_v<Operation, std::negate<>> ? 1 : 2;
        static constexpr std::size_t stride = arity + 1;
        static constexpr std::size_t gates_amount = 1;

        static constexpr std::size_t capacity(std::size_t witnesses) {
            const auto width = witness_layout::columns<Layout>(witnesses);
            if (width < stride) {
                throw std::invalid_argument("Insufficient witness columns for a batch operation");
            }
            return width / stride;
        }

        static constexpr std::size_t get_rows_amount(std::size_t witnesses, std::size_t count) {
            const auto per_row = capacity(witnesses);
            return count / per_row + (count % per_row != 0);
        }

        static manifest_type get_manifest() {
            return witness_layout::manifest<Layout>(stride, 300, stride);
        }

        class gate_manifest_type : public component_gate_manifest {
            std::size_t per_row;

        public:
            explicit gate_manifest_type(std::size_t witnesses) : per_row(capacity(witnesses)) {
            }

            bool operator<(const component_gate_manifest *other) const override {
                return per_row < static_cast<const gate_manifest_type *>(other)->per_row;
            }

            std::uint32_t gates_amount() const override {
                return batch_arithmetic::gates_amount;
            }
        };

        static gate_manifest get_gate_manifest(std::size_t witnesses, std::size_t) {
            return gate_manifest(gate_manifest_type(witnesses));
        }

        const std::size_t n;
        const std::size_t per_row = capacity(this->witness_amount());
        const std::size_t rows_amount = get_rows_amount(this->witness_amount(), n);

        struct unary_input {
            std::vector<var> x;

            std::vector<std::reference_wrapper<var>> all_vars() {
                return {x.begin(), x.end()};
            }
        };

        struct binary_input {
            std::vector<std::pair<var, var>> arr;

            std::vector<std::reference_wrapper<var>> all_vars() {
                std::vector<std::reference_wrapper<var>> result;
                result.reserve(2 * arr.size());
                for (auto &[a, b] : arr) {
                    result.emplace_back(a);
                    result.emplace_back(b);
                }
                return result;
            }
        };

        using input_type = std::conditional_t<arity == 1, unary_input, binary_input>;

        void check_size(const input_type &input) const {
            const auto size = [&] {
                if constexpr (arity == 1) {
                    return input.x.size();
                } else {
                    return input.arr.size();
                }
            }();
            if (size != n) {
                throw std::invalid_argument("Batch arithmetic input size differs from setup");
            }
        }

        static std::array<var, arity> operands(const input_type &input, std::size_t i) {
            if constexpr (arity == 1) {
                return {input.x[i]};
            } else {
                return {input.arr[i].first, input.arr[i].second};
            }
        }

        struct result_type {
            std::vector<var> output;
            std::size_t n;

            result_type(const batch_arithmetic &component, std::size_t start) : n(component.n) {
                output.reserve(n);
                for (std::size_t i = 0; i < n; ++i) {
                    output.emplace_back(component.W(i % component.per_row * stride + arity),
                                        start + i / component.per_row, false);
                }
            }

            std::vector<std::reference_wrapper<var>> all_vars() {
                return {output.begin(), output.end()};
            }
        };

        template<typename Witnesses = std::initializer_list<std::uint32_t>>
        explicit batch_arithmetic(Witnesses witness, std::size_t count) :
            component_type(witness, {}, {}, get_manifest(), Layout {}), n(count) {
        }

        template<typename Witnesses = std::initializer_list<std::uint32_t>,
                 typename Constants = std::initializer_list<std::uint32_t>,
                 typename PublicInputs = std::initializer_list<std::uint32_t>>
        batch_arithmetic(Witnesses witness, Constants constant, PublicInputs public_input, std::size_t count) :
            component_type(witness, constant, public_input, get_manifest(), Layout {}), n(count) {
        }
    };

    template<typename Arithmetization, typename Field, typename Layout = witness_layout::flexible>
    using additions = batch_arithmetic<Arithmetization, Field, std::plus<>, Layout>;

    template<typename Arithmetization, typename Field, typename Layout = witness_layout::flexible>
    using multiplications = batch_arithmetic<Arithmetization, Field, std::multiplies<>, Layout>;

    template<typename Arithmetization, typename Field, typename Layout = witness_layout::flexible>
    using negate = batch_arithmetic<Arithmetization, Field, std::negate<>, Layout>;

    template<typename Field, typename Layout = witness_layout::flexible>
    using plonk_additions = additions<crypto3::zk::snark::plonk_constraint_system<Field>, Field, Layout>;

    template<typename Field, typename Layout = witness_layout::flexible>
    using plonk_multiplications = multiplications<crypto3::zk::snark::plonk_constraint_system<Field>, Field, Layout>;

    template<typename Field, typename Layout = witness_layout::flexible>
    using plonk_negate = negate<crypto3::zk::snark::plonk_constraint_system<Field>, Field, Layout>;

    template<typename Field, typename Operation, typename Layout>
    using plonk_batch_arithmetic =
        batch_arithmetic<crypto3::zk::snark::plonk_constraint_system<Field>, Field, Operation, Layout>;

    template<typename Field, typename Operation, typename Layout>
    typename plonk_batch_arithmetic<Field, Operation, Layout>::result_type
        generate_assignments(const plonk_batch_arithmetic<Field, Operation, Layout> &component,
                             assignment<crypto3::zk::snark::plonk_constraint_system<Field>> &assignment,
                             const typename plonk_batch_arithmetic<Field, Operation, Layout>::input_type &input,
                             std::size_t start) {
        using batch = plonk_batch_arithmetic<Field, Operation, Layout>;
        component.check_size(input);
        std::size_t current = 0;
        for (std::size_t row = start; row < start + component.rows_amount; ++row) {
            std::size_t column = 0;
            for (std::size_t block = 0; block < component.per_row && current < component.n; ++block, ++current) {
                const auto operands = batch::operands(input, current);
                std::array<typename Field::value_type, batch::arity> values;
                for (std::size_t i = 0; i < values.size(); ++i) {
                    values[i] = var_value(assignment, operands[i]);
                    assignment.witness(component.W(column++), row) = values[i];
                }
                assignment.witness(component.W(column++), row) = std::apply(Operation {}, values);
            }
            // Zero the unused slots in the last row as well as any incomplete trailing group.
            for (; column < component.witness_amount(); ++column) {
                assignment.witness(component.W(column), row) = 0;
            }
        }
        return {component, start};
    }

    template<typename Field, typename Operation, typename Layout>
    std::size_t generate_gates(const plonk_batch_arithmetic<Field, Operation, Layout> &component,
                               circuit<crypto3::zk::snark::plonk_constraint_system<Field>> &bp,
                               assignment<crypto3::zk::snark::plonk_constraint_system<Field>> &,
                               const typename plonk_batch_arithmetic<Field, Operation, Layout>::input_type &) {
        using batch = plonk_batch_arithmetic<Field, Operation, Layout>;
        using var = typename batch::var;
        std::vector<crypto3::zk::snark::plonk_constraint<Field>> constraints;
        constraints.reserve(component.per_row);
        for (std::size_t block = 0; block < component.per_row; ++block) {
            auto column = block * batch::stride;
            std::array<var, batch::arity> operands;
            for (auto &operand : operands) {
                operand = var(component.W(column++), 0, true);
            }
            const var output(component.W(column), 0, true);
            constraints.emplace_back(std::apply(Operation {}, operands) - output);
        }
        return bp.add_gate(constraints);
    }

    template<typename Field, typename Operation, typename Layout>
    void generate_copy_constraints(const plonk_batch_arithmetic<Field, Operation, Layout> &component,
                                   circuit<crypto3::zk::snark::plonk_constraint_system<Field>> &bp,
                                   assignment<crypto3::zk::snark::plonk_constraint_system<Field>> &,
                                   const typename plonk_batch_arithmetic<Field, Operation, Layout>::input_type &input,
                                   std::size_t start) {
        using batch = plonk_batch_arithmetic<Field, Operation, Layout>;
        using var = typename batch::var;
        component.check_size(input);
        for (std::size_t i = 0; i < component.n; ++i) {
            auto column = i % component.per_row * batch::stride;
            for (const auto &operand : batch::operands(input, i)) {
                bp.add_copy_constraint({operand, var(component.W(column++), start + i / component.per_row, false)});
            }
        }
    }

    template<typename Field, typename Operation, typename Layout>
    typename plonk_batch_arithmetic<Field, Operation, Layout>::result_type
        generate_circuit(const plonk_batch_arithmetic<Field, Operation, Layout> &component,
                         circuit<crypto3::zk::snark::plonk_constraint_system<Field>> &bp,
                         assignment<crypto3::zk::snark::plonk_constraint_system<Field>> &assignment,
                         const typename plonk_batch_arithmetic<Field, Operation, Layout>::input_type &input,
                         std::size_t start) {
        generate_copy_constraints(component, bp, assignment, input, start);
        const auto selector = generate_gates(component, bp, assignment, input);
        if (component.rows_amount != 0) {
            assignment.enable_selector(selector, start, start + component.rows_amount - 1);
        }
        return {component, start};
    }
}    // namespace nil::blueprint::components
