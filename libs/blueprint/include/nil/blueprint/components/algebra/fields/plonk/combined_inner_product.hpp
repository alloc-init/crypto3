//---------------------------------------------------------------------------//
// Copyright (c) 2021 Mikhail Komarov <nemo@nil.foundation>
// Copyright (c) 2021 Nikita Kaskov <nbering@nil.foundation>
// Copyright (c) 2022 Alisa Cherniaeva <a.cherniaeva@nil.foundation>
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

#ifndef CRYPTO3_BLUEPRINT_COMPONENTS_PLONK_FIELD_COMBINED_INNER_PRODUCT_HPP
#define CRYPTO3_BLUEPRINT_COMPONENTS_PLONK_FIELD_COMBINED_INNER_PRODUCT_HPP

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <initializer_list>
#include <vector>

#include <nil/blueprint/components/algebra/fields/plonk/addition.hpp>
#include <nil/blueprint/components/algebra/fields/plonk/multiplication.hpp>
#include <nil/blueprint/components/systems/snark/plonk/verifier/pow_factor.hpp>

namespace nil::blueprint::components {
    // Sum xi^i * (f_zeta1[i] + r * f_zeta2[i]) over the K pairs.
    template<typename Arithmetization, std::size_t K, typename Layout = witness_layout::fixed<10>>
    class combined_inner_product;

    template<typename Field, std::size_t K, typename Layout>
    class combined_inner_product<crypto3::zk::snark::plonk_constraint_system<Field>, K, Layout>
        : public plonk_component<Field> {
        static_assert(K > 0);
        using evaluator = plonk_pow_factor<Field, Layout>;
        using multiply = plonk_multiplication<Field>;
        using add = plonk_native_addition<Field>;

    public:
        using component_type = plonk_component<Field>;
        using layout_type = Layout;
        using var = typename component_type::var;
        using manifest_type = plonk_component_manifest;

        static manifest_type get_manifest() {
            return evaluator::get_manifest(K - 1);
        }

        static gate_manifest get_gate_manifest(std::size_t witnesses) {
            auto gates = evaluator::get_gate_manifest(witnesses, K - 1);
            gates.merge_with(multiply::get_gate_manifest(3));
            gates.merge_with(add::get_gate_manifest(3));
            return gates;
        }

        static constexpr std::size_t get_rows_amount(std::size_t witnesses) {
            return 2 * evaluator::get_rows_amount(witnesses, K - 1) + multiply::get_rows_amount(3) +
                   add::get_rows_amount(3);
        }

        const std::size_t rows_amount = get_rows_amount(this->witness_amount());

        struct input_type {
            std::array<var, K> f_zeta1, f_zeta2;
            var xi, r;

            std::vector<std::reference_wrapper<var>> all_vars() {
                std::vector<std::reference_wrapper<var>> vars {xi, r};
                vars.insert(vars.end(), f_zeta1.begin(), f_zeta1.end());
                vars.insert(vars.end(), f_zeta2.begin(), f_zeta2.end());
                return vars;
            }
        };

        struct result_type {
            var output;

            std::vector<std::reference_wrapper<var>> all_vars() {
                return {output};
            }
        };

        template<typename Witnesses = std::initializer_list<std::uint32_t>,
                 typename Constants = std::initializer_list<std::uint32_t>,
                 typename PublicInputs = std::initializer_list<std::uint32_t>>
        combined_inner_product(Witnesses witness, Constants constant, PublicInputs public_input) :
            component_type(witness, constant, public_input, get_manifest(), Layout {}) {
        }

        template<typename Generate>
        result_type generate(const input_type &input, std::size_t row, Generate generate_component) const {
            const evaluator polynomial(this->_W, this->_C, this->_PI, K - 1);
            const auto evaluate = [&](const auto &coefficients) {
                // pow_factor uses Horner order, highest coefficient first.
                typename evaluator::input_type args {input.xi, {coefficients.rbegin(), coefficients.rend()}};
                const auto value = generate_component(polynomial, args, row).output;
                row += polynomial.rows_amount;
                return value;
            };
            const auto left = evaluate(input.f_zeta1);
            const auto right = evaluate(input.f_zeta2);
            const std::array wires {this->W(0), this->W(1), this->W(2)};
            const multiply mul(wires);
            const auto scaled = generate_component(mul, typename multiply::input_type {input.r, right}, row).output;
            row += mul.rows_amount;
            return {generate_component(add(wires), typename add::input_type {left, scaled}, row).output};
        }
    };

    template<typename Field, std::size_t K, typename Layout = witness_layout::fixed<10>>
    using plonk_combined_inner_product =
        combined_inner_product<crypto3::zk::snark::plonk_constraint_system<Field>, K, Layout>;

    template<typename Field, std::size_t K, typename Layout>
    auto generate_assignments(const plonk_combined_inner_product<Field, K, Layout> &component,
                              assignment<crypto3::zk::snark::plonk_constraint_system<Field>> &table,
                              const typename plonk_combined_inner_product<Field, K, Layout>::input_type &input,
                              std::size_t start) {
        return component.generate(input, start, [&](const auto &part, const auto &args, auto row) {
            return generate_assignments(part, table, args, row);
        });
    }

    template<typename Field, std::size_t K, typename Layout>
    auto generate_circuit(const plonk_combined_inner_product<Field, K, Layout> &component,
                          circuit<crypto3::zk::snark::plonk_constraint_system<Field>> &bp,
                          assignment<crypto3::zk::snark::plonk_constraint_system<Field>> &table,
                          const typename plonk_combined_inner_product<Field, K, Layout>::input_type &input,
                          std::size_t start) {
        return component.generate(input, start, [&](const auto &part, const auto &args, auto row) {
            return generate_circuit(part, bp, table, args, row);
        });
    }
}    // namespace nil::blueprint::components

#endif    // CRYPTO3_BLUEPRINT_COMPONENTS_PLONK_FIELD_COMBINED_INNER_PRODUCT_HPP
