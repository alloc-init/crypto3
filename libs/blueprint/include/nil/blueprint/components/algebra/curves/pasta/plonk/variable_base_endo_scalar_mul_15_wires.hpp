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
// @file Declaration of interfaces for auxiliary components for the VARIABLE_BASE_ENDO_SCALAR_MUL component.
//---------------------------------------------------------------------------//

#ifndef CRYPTO3_BLUEPRINT_COMPONENTS_PLONK_VARIABLE_BASE_ENDO_SCALAR_MUL_15_WIRES_HPP
#define CRYPTO3_BLUEPRINT_COMPONENTS_PLONK_VARIABLE_BASE_ENDO_SCALAR_MUL_15_WIRES_HPP

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <initializer_list>
#include <memory>
#include <type_traits>
#include <vector>

#include <nil/crypto3/algebra/curves/pallas.hpp>
#include <nil/crypto3/algebra/curves/vesta.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/pallas.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/vesta.hpp>
#include <nil/blueprint/components/algebra/curves/pasta/plonk/unified_addition.hpp>
#include <nil/blueprint/components/algebra/fields/plonk/multiplication.hpp>

namespace nil::blueprint::components {

    // A finite affine Pasta point and a 128-bit challenge. Each two challenge bits select
    // a signed T or phi(T) for the recurrence P <- 2P + Q.
    template<typename ArithmetizationType, typename CurveType>
    class curve_element_variable_base_endo_scalar_mul;

    template<typename FieldType, typename CurveType>
    class curve_element_variable_base_endo_scalar_mul<crypto3::zk::snark::plonk_constraint_system<FieldType>, CurveType>
        : public plonk_component<FieldType> {
        using base_type = plonk_component<FieldType>;
        using multiplication_type = plonk_multiplication<FieldType>;
        using addition_type = plonk_native_unified_addition<FieldType, CurveType>;
        static_assert(std::is_same_v<CurveType, crypto3::algebra::curves::pallas> ||
                      std::is_same_v<CurveType, crypto3::algebra::curves::vesta>);
        static_assert(std::is_same_v<FieldType, typename CurveType::base_field_type>);

    public:
        using var = typename base_type::var;
        using manifest_type = plonk_component_manifest;
        using value_type = typename FieldType::value_type;

        static constexpr std::size_t bits_amount = 128;
        static constexpr std::size_t rounds = bits_amount / 4;
        static constexpr std::size_t setup_rows =
            multiplication_type::get_rows_amount(3) + 2 * addition_type::get_rows_amount(11);
        static constexpr std::size_t rows_amount = setup_rows + rounds + 1;
        static constexpr std::size_t gates_amount = 1;
        static constexpr value_type endo =
            value_type(crypto3::algebra::fields::arithmetic_params<FieldType>::multiplicative_generator)
                .pow(typename FieldType::integral_type((FieldType::modulus - 1) / 3));

        struct gate_manifest_type : component_gate_manifest {
            std::uint32_t gates_amount() const override {
                return curve_element_variable_base_endo_scalar_mul::gates_amount;
            }
        };

        static gate_manifest get_gate_manifest(std::size_t) {
            static const auto manifest = gate_manifest(gate_manifest_type())
                                             .merge_with(multiplication_type::get_gate_manifest(3))
                                             .merge_with(addition_type::get_gate_manifest(11));
            return manifest;
        }

        static manifest_type get_manifest() {
            return manifest_type(std::make_shared<manifest_single_value_param>(15), true);
        }

        static constexpr std::size_t get_rows_amount(std::size_t) {
            return rows_amount;
        }

        struct input_type {
            struct var_ec_point {
                var x, y;
            };
            var_ec_point T;
            var b;

            std::vector<std::reference_wrapper<var>> all_vars() {
                return {T.x, T.y, b};
            }
        };

        struct result_type {
            var X, Y;

            result_type(const curve_element_variable_base_endo_scalar_mul &component, std::uint32_t start_row) :
                X(component.W(4), start_row + rows_amount - 1, false),
                Y(component.W(5), start_row + rows_amount - 1, false) {
            }

            std::vector<std::reference_wrapper<var>> all_vars() {
                return {X, Y};
            }
        };

        template<typename Witnesses, typename Constants, typename PublicInputs>
        curve_element_variable_base_endo_scalar_mul(const Witnesses &witnesses, const Constants &constants,
                                                    const PublicInputs &public_inputs) :
            base_type(witnesses, constants, public_inputs, get_manifest()) {
        }

        curve_element_variable_base_endo_scalar_mul(std::initializer_list<std::uint32_t> witnesses,
                                                    std::initializer_list<std::uint32_t>
                                                        constants,
                                                    std::initializer_list<std::uint32_t>
                                                        public_inputs) :
            base_type(witnesses, constants, public_inputs, get_manifest()) {
        }

        // The first three rows compute 2 * (T + phi(T)), with phi(x,y) = (endo * x,y).
        template<typename Generate>
        typename addition_type::result_type initial_accumulator(const input_type &input, std::uint32_t row,
                                                                Generate generate) const {
            multiplication_type mul({this->W(0), this->W(1), this->W(2)}, {}, {});
            addition_type add({this->W(0), this->W(1), this->W(2), this->W(3), this->W(4), this->W(5), this->W(6),
                               this->W(7), this->W(8), this->W(9), this->W(10)},
                              {}, {});
            var coefficient(this->C(0), row + 1, false, var::column_type::constant);
            auto phi_x = generate(mul, typename multiplication_type::input_type {input.T.x, coefficient}, row);
            row += mul.rows_amount;
            auto sum = generate(
                add, typename addition_type::input_type {{input.T.x, input.T.y}, {phi_x.output, input.T.y}}, row);
            row += add.rows_amount;
            return generate(add, typename addition_type::input_type {{sum.X, sum.Y}, {sum.X, sum.Y}}, row);
        }
    };

    template<typename FieldType, typename CurveType>
    using plonk_curve_element_variable_base_endo_scalar_mul =
        curve_element_variable_base_endo_scalar_mul<crypto3::zk::snark::plonk_constraint_system<FieldType>, CurveType>;

    template<typename FieldType, typename CurveType>
    auto generate_assignments(
        const plonk_curve_element_variable_base_endo_scalar_mul<FieldType, CurveType> &component,
        assignment<crypto3::zk::snark::plonk_constraint_system<FieldType>> &assignment,
        const typename plonk_curve_element_variable_base_endo_scalar_mul<FieldType, CurveType>::input_type &input,
        std::uint32_t start_row) {
        using component_type = plonk_curve_element_variable_base_endo_scalar_mul<FieldType, CurveType>;
        using point_type =
            typename CurveType::template g1_type<crypto3::algebra::curves::coordinates::affine>::value_type;
        using value_type = typename FieldType::value_type;

        auto initial = component.initial_accumulator(
            input, start_row, [&](const auto &subcomponent, const auto &inputs, auto row) {
                return generate_assignments(subcomponent, assignment, inputs, row);
            });
        point_type accumulator(var_value(assignment, initial.X), var_value(assignment, initial.Y));
        const point_type base(var_value(assignment, input.T.x), var_value(assignment, input.T.y));
        const auto phi_x = component.endo * base.X;
        const auto scalar = var_value(assignment, input.b).to_integral();
        value_type prefix = 0;
        auto row = start_row + component.setup_rows;

        for (std::size_t round = 0; round < component.rounds; ++round, ++row) {
            assignment.witness(component.W(0), row) = base.X;
            assignment.witness(component.W(1), row) = base.Y;
            assignment.witness(component.W(4), row) = accumulator.X;
            assignment.witness(component.W(5), row) = accumulator.Y;
            assignment.witness(component.W(6), row) = prefix;

            std::array<bool, 4> bits;
            for (std::size_t i = 0; i < bits.size(); ++i) {
                bits[i] = boost::multiprecision::bit_test(scalar, component.bits_amount - 1 - 4 * round - i);
                assignment.witness(component.W(11 + i), row) = bits[i];
                prefix = prefix.doubled() + bits[i];
            }

            // Each pair selects either sign of T or phi(T), then updates P to 2P + Q.
            for (std::size_t step = 0; step < 2; ++step) {
                point_type selected(bits[2 * step] ? phi_x : base.X, bits[2 * step + 1] ? base.Y : -base.Y);
                auto dx = selected.X - accumulator.X;
                value_type slope = dx.is_zero() ? value_type::zero() : (selected.Y - accumulator.Y) * dx.inversed();
                auto dx_second = accumulator.X.doubled() + selected.X - slope.squared();
                value_type second_slope =
                    dx_second.is_zero() ? value_type::zero() : accumulator.Y.doubled() * dx_second.inversed() - slope;
                assignment.witness(component.W(9 + step), row) = slope;
                assignment.witness(component.W(2 + step), row) = second_slope;
                auto next_x = selected.X + second_slope.squared() - slope.squared();
                accumulator = point_type(next_x, (accumulator.X - next_x) * second_slope - accumulator.Y);
                if (step == 0) {
                    assignment.witness(component.W(7), row) = accumulator.X;
                    assignment.witness(component.W(8), row) = accumulator.Y;
                }
            }
        }
        assignment.witness(component.W(4), row) = accumulator.X;
        assignment.witness(component.W(5), row) = accumulator.Y;
        assignment.witness(component.W(6), row) = prefix;
        return typename component_type::result_type(component, start_row);
    }

    template<typename FieldType, typename CurveType>
    auto generate_circuit(
        const plonk_curve_element_variable_base_endo_scalar_mul<FieldType, CurveType> &component,
        circuit<crypto3::zk::snark::plonk_constraint_system<FieldType>> &bp,
        assignment<crypto3::zk::snark::plonk_constraint_system<FieldType>> &assignment,
        const typename plonk_curve_element_variable_base_endo_scalar_mul<FieldType, CurveType>::input_type &input,
        std::uint32_t start_row) {
        using component_type = plonk_curve_element_variable_base_endo_scalar_mul<FieldType, CurveType>;
        using var = typename component_type::var;
        using constraint_type = crypto3::zk::snark::plonk_constraint<FieldType>;

        assignment.constant(component.C(0), start_row) = 0;
        assignment.constant(component.C(0), start_row + 1) = component.endo;
        auto initial = component.initial_accumulator(
            input, start_row, [&](const auto &subcomponent, const auto &inputs, auto row) {
                return generate_circuit(subcomponent, bp, assignment, inputs, row);
            });
        const auto first_row = start_row + component.setup_rows;
        const auto final_row = first_row + component.rounds;
        bp.add_copy_constraint({var(component.W(4), first_row, false), initial.X});
        bp.add_copy_constraint({var(component.W(5), first_row, false), initial.Y});
        bp.add_copy_constraint(
            {var(component.W(6), first_row, false), var(component.C(0), start_row, false, var::column_type::constant)});
        bp.add_copy_constraint({var(component.W(6), final_row, false), input.b});
        for (auto row = first_row; row < final_row; ++row) {
            bp.add_copy_constraint({var(component.W(0), row, false), input.T.x});
            bp.add_copy_constraint({var(component.W(1), row, false), input.T.y});
        }

        const var base_x(component.W(0), 0), base_y(component.W(1), 0);
        const var bit0(component.W(11), 0), bit1(component.W(12), 0);
        const var bit2(component.W(13), 0), bit3(component.W(14), 0);
        const var acc_x(component.W(4), 0), acc_y(component.W(5), 0);
        const var mid_x(component.W(7), 0), mid_y(component.W(8), 0);
        const var next_x(component.W(4), 1), next_y(component.W(5), 1);

        using curve_params = typename CurveType::template g1_type<>::params_type;
        std::vector<constraint_type> constraints = {
            base_y * base_y - base_x * base_x * base_x - typename FieldType::value_type(curve_params::b),
            bit0 * (1 - bit0),
            bit1 * (1 - bit1),
            bit2 * (1 - bit2),
            bit3 * (1 - bit3),
            var(component.W(6), 1) - (16 * var(component.W(6), 0) + 8 * bit0 + 4 * bit1 + 2 * bit2 + bit3)};
        // Constrain the two slopes and the output of (P + Q) + P. Keeping the second
        // slope in W2/W3 determines out_x even when out_x equals x. For a finite
        // Pasta input the additions here are nonexceptional: after k bit pairs,
        // P = aT + b*phi(T) with 0 < a,b < 3*2^k. For k <= 64 neither P = +/-Q
        // nor 2P = -Q is possible: the corresponding nonzero Eisenstein norm
        // A^2 - A*B + B^2 is smaller than the prime group order.
        auto constrain_step = [&](var x, var y, var out_x, var out_y, var slope, var second_slope, var use_endo,
                                  var positive) {
            auto qx = (1 + (component.endo - 1) * use_endo) * base_x;
            auto qy = (2 * positive - 1) * base_y;
            auto slope_squared = slope * slope;
            constraints.emplace_back((qx - x) * slope - qy + y);
            constraints.emplace_back((2 * x + qx - slope_squared) * (second_slope + slope) - 2 * y);
            constraints.emplace_back(out_x - qx - second_slope * second_slope + slope_squared);
            constraints.emplace_back(out_y + y - (x - out_x) * second_slope);
        };
        constrain_step(acc_x, acc_y, mid_x, mid_y, var(component.W(9), 0), var(component.W(2), 0), bit0, bit1);
        constrain_step(mid_x, mid_y, next_x, next_y, var(component.W(10), 0), var(component.W(3), 0), bit2, bit3);
        auto selector = bp.add_gate(constraints);
        assignment.enable_selector(selector, first_row, final_row - 1);
        return typename component_type::result_type(component, start_row);
    }
}    // namespace nil::blueprint::components

#endif    // CRYPTO3_BLUEPRINT_COMPONENTS_PLONK_VARIABLE_BASE_ENDO_SCALAR_MUL_15_WIRES_HPP
