#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <stdexcept>
#include <unordered_map>
#include <utility>
#include <vector>

#include <nil/crypto3/zk/math/expression_visitors.hpp>
#include <nil/blueprint/components/algebra/fields/plonk/division.hpp>
#include <nil/blueprint/components/systems/snark/plonk/placeholder/detail/expression_evaluation_component.hpp>
#include <nil/blueprint/components/systems/snark/plonk/placeholder/gate_argument_verifier.hpp>
#include <nil/blueprint/components/systems/snark/plonk/placeholder/permutation_argument_verifier.hpp>
#include <nil/blueprint/components/systems/snark/plonk/verifier/constant_pow.hpp>
#include <nil/blueprint/components/systems/snark/plonk/verifier/lookup_identities.hpp>
#include <nil/blueprint/components/systems/snark/plonk/verifier/pow_factor.hpp>
#include <nil/blueprint/components/systems/snark/plonk/verifier/proof_input_type.hpp>

namespace nil::blueprint::components::detail {

    template<typename Params>
    struct placeholder_identities {
        using field = typename Params::field_type;
        using value_type = typename field::value_type;
        using system = typename Params::constraint_system_type;
        using var = typename system::variable_type;
        using openings_type = placeholder_openings<Params>;
        using common_data = typename openings_type::common_data_type;
        using input_type = placeholder_proof_input_type<Params>;
        using gate_component_type = plonk_basic_constraints_verifier<field>;
        using permutation_component_type = plonk_permutation_verifier<field>;
        using power_component = plonk_constant_pow<field>;
        using quotient_component = plonk_pow_factor<field, witness_layout::fixed<10>>;

        struct challenges {
            var beta, gamma;
            std::vector<var> partition_alphas;
            var lookup_theta, lookup_alpha, h_challenge, g_challenge;
            var gate_theta;
            std::array<var, 8> alphas;
            var xi;
        };

        system cs;
        typename common_data::table_description_type desc;
        typename common_data::columns_rotations_type rotations;
        std::vector<std::size_t> permuted_columns;
        std::size_t max_chunks;
        value_type omega;

        placeholder_identities(const system &cs, const common_data &data) :
            cs(cs), desc(data.desc), rotations(data.columns_rotations), permuted_columns(data.permuted_columns),
            max_chunks(data.max_quotient_chunks), omega(data.basic_domain->get_domain_element(1)) {
        }

        static std::vector<std::size_t> gate_sizes(const system &cs) {
            std::vector<std::size_t> sizes;
            for (const auto &gate : cs.gates()) {
                if (!gate.constraints.empty()) {
                    sizes.push_back(gate.constraints.size());
                }
            }
            return sizes;
        }

        // The permutation component packs pairs of factors into six columns.
        static constexpr std::size_t width = 6;
        static bool use_permutation_component(std::size_t parts, std::size_t columns) {
            return parts == 1 && columns >= 2;
        }

        static void add_gates(gate_manifest &manifest, const system &cs, const common_data &data,
                              const openings_type &openings) {
            manifest.merge_with(power_component::get_gate_manifest(width, data.desc.rows_amount));
            manifest.merge_with(
                quotient_component::get_gate_manifest(10, openings.batches.at(crypto3::zk::snark::QUOTIENT_BATCH) - 1));
            auto sizes = gate_sizes(cs);
            if (!sizes.empty()) {
                manifest.merge_with(gate_component_type::get_gate_manifest(width, sizes));
            }
            if (use_permutation_component(data.permutation_parts, data.permuted_columns.size())) {
                manifest.merge_with(permutation_component_type::get_gate_manifest(width, data.permuted_columns.size()));
            }
        }

        static std::size_t rows(const system &cs, const common_data &data, const openings_type &openings) {
            auto sizes = gate_sizes(cs);
            const auto columns = data.permuted_columns.size();
            const auto degree = openings.batches.at(crypto3::zk::snark::QUOTIENT_BATCH) - 1;
            return power_component::get_rows_amount(width, data.desc.rows_amount) +
                   quotient_component::get_rows_amount(10, degree) +
                   gate_component_type::get_rows_amount(width, sizes) +
                   (use_permutation_component(openings.permutation_parts, columns) ?
                        permutation_component_type::get_rows_amount(width, columns) :
                        0);
        }

        // Emit the same operations in both passes. Blueprint packs the field operations
        // into batches after laying out the argument components.
        struct evaluation {
            using var = typename placeholder_identities::var;
            const placeholder_identities &plan;
            const openings_type &openings;
            const input_type &input;
            const challenges &ch;
            assignment<system> &table;
            circuit<system> *bp;
            std::unordered_map<var, var> variables;
            var one, zero, vanishing, q_last, q_blind;

            var constant(value_type v) {
                return table.add_batch_constant_variable(v);
            }
            var add(var a, var b) {
                return table.template add_input_to_batch<plonk_native_addition<field>>({a, b}, bp != nullptr).output;
            }
            var sub(var a, var b) {
                return table.template add_input_to_batch<plonk_subtraction<field>>({a, b}, bp != nullptr).output;
            }
            var mul(var a, var b) {
                return table.template add_input_to_batch<plonk_multiplication<field>>({a, b}, bp != nullptr).output;
            }
            var divide(var a, var b) {
                return table.template add_input_to_batch<plonk_division<field>>({a, b}, bp != nullptr).output;
            }
            void equal(var a, var b) {
                if (bp) {
                    bp->add_copy_constraint({a, b});
                }
            }

            // Address the authenticated openings in native order, before dFRI sorting.
            var polynomial(std::size_t batch, std::size_t index, std::size_t point = 0) const {
                return input.lpc.evaluations.at(openings.offsets.at({batch, index}) + point);
            }
            var at_rotation(std::size_t global, int rotation) const {
                using namespace crypto3::zk::snark;
                const auto &points = plan.rotations.at(global);
                const auto it = points.find(rotation);
                if (it == points.end()) {
                    throw std::invalid_argument("Missing Placeholder column rotation");
                }
                const auto point = std::distance(points.begin(), it);
                const auto count = plan.desc.witness_columns + plan.desc.public_input_columns;
                if (global < count) {
                    return polynomial(VARIABLE_VALUES_BATCH, global, point);
                }
                return polynomial(FIXED_VALUES_BATCH, 2 * plan.permuted_columns.size() + 2 + global - count, point);
            }

            evaluation(const placeholder_identities &plan, const openings_type &openings, const input_type &input,
                       const challenges &ch, assignment<system> &table, circuit<system> *bp) :
                plan(plan), openings(openings), input(input), ch(ch), table(table), bp(bp) {
                using namespace crypto3::zk::snark;
                zero = constant(value_type::zero());
                one = constant(value_type::one());
                const auto first = 2 * plan.permuted_columns.size();
                q_last = polynomial(FIXED_VALUES_BATCH, first);
                q_blind = polynomial(FIXED_VALUES_BATCH, first + 1);
            }

            var lagrange_zero(var x) {
                return divide(vanishing, mul(constant(value_type(plan.desc.rows_amount)), sub(x, one)));
            }

            var column(const var &v) {
                using namespace crypto3::zk::snark;
                if (v.type == var::column_type::selector &&
                    (v.index == PLONK_SPECIAL_SELECTOR_ALL_ROWS_SELECTED ||
                     v.index == PLONK_SPECIAL_SELECTOR_ALL_USABLE_ROWS_SELECTED ||
                     v.index == PLONK_SPECIAL_SELECTOR_ALL_NON_FIRST_USABLE_ROWS_SELECTED)) {
                    if (v.rotation != 0 && v.rotation != 1) {
                        throw std::invalid_argument("Invalid special selector rotation");
                    }
                    if (v.index == PLONK_SPECIAL_SELECTOR_ALL_ROWS_SELECTED) {
                        return v.rotation ? sub(one, lagrange_zero(mul(ch.xi, constant(plan.omega)))) : one;
                    }
                    const auto first = 2 * plan.permuted_columns.size();
                    const auto selected = v.rotation ? sub(sub(one, polynomial(FIXED_VALUES_BATCH, first, 1)),
                                                           polynomial(FIXED_VALUES_BATCH, first + 1, 1)) :
                                                       sub(sub(one, q_last), q_blind);
                    if (v.index == PLONK_SPECIAL_SELECTOR_ALL_USABLE_ROWS_SELECTED) {
                        return selected;
                    }
                    return sub(selected, lagrange_zero(v.rotation ? mul(ch.xi, constant(plan.omega)) : ch.xi));
                }
                return at_rotation(plan.desc.global_index(v), v.rotation);
            }

            var evaluate(const crypto3::zk::snark::expression<var> &expr) {
                crypto3::zk::snark::expression_for_each_variable_visitor<var> visitor([&](const var &v) {
                    if (!variables.contains(v)) {
                        variables.emplace(v, column(v));
                    }
                });
                visitor.visit(expr);
                typename plonk_expression_evaluation_component<field>::expression_evaluator_type evaluator(
                    table, variables, bp != nullptr);
                return evaluator.visit(expr);
            }

            void verify_public_inputs() {
                if (input.public_inputs.size() != openings.public_input_sizes.size()) {
                    throw std::invalid_argument("Missing Placeholder public input columns");
                }
                for (std::size_t i = 0; i < input.public_inputs.size(); ++i) {
                    const auto &values = input.public_inputs[i];
                    if (values.size() != openings.public_input_sizes[i]) {
                        throw std::invalid_argument("Incorrect Placeholder public input length");
                    }
                    // L_j(xi) = omega^j * Z(xi) / (n * (xi - omega^j)).
                    auto sum = zero;
                    auto root = value_type::one();
                    for (auto value : values) {
                        const auto w = constant(root);
                        sum = add(sum, divide(mul(value, w), sub(ch.xi, w)));
                        root *= plan.omega;
                    }
                    const auto scale = mul(vanishing, constant(value_type(plan.desc.rows_amount).inversed()));
                    equal(mul(sum, scale), at_rotation(plan.desc.witness_columns + i, 0));
                }
            }

            template<typename Generate>
            std::array<var, 3> permutation(const std::array<std::uint32_t, width> &wires, Generate &generate,
                                           std::size_t &row) {
                using namespace crypto3::zk::snark;
                const auto m = plan.permuted_columns.size();
                const auto parts = openings.permutation_parts;
                const auto v = polynomial(PERMUTATION_BATCH, 0);
                const auto shifted = polynomial(PERMUTATION_BATCH, 0, 1);
                const auto l0 = lagrange_zero(ch.xi);
                if (use_permutation_component(parts, m)) {
                    permutation_component_type component(wires, m);
                    typename permutation_component_type::input_type args {
                        {}, {}, {}, l0, v, shifted, q_last, q_blind, {ch.beta, ch.gamma}};
                    for (std::size_t i = 0; i < m; ++i) {
                        args.f.push_back(at_rotation(plan.permuted_columns[i], 0));
                        args.Se.push_back(polynomial(FIXED_VALUES_BATCH, i));
                        args.Ssigma.push_back(polynomial(FIXED_VALUES_BATCH, m + i));
                    }
                    auto result = generate(component, args, row);
                    row += component.rows_amount;
                    return result.output;
                }

                // The intermediate products link consecutive partitions. Each boundary
                // except the final one has its own transcript weight.
                const auto chunk = parts == 1 ? m : plan.max_chunks - 1;
                var previous = v, transition = zero;
                std::size_t i = 0;
                for (std::size_t p = 0; p < parts; ++p) {
                    auto id = previous;
                    auto next = p + 1 == parts ? shifted : polynomial(PERMUTATION_BATCH, p + 1);
                    auto sigma = next;
                    const auto end = std::min(i + chunk, m);
                    for (; i < end; ++i) {
                        const auto f = add(at_rotation(plan.permuted_columns[i], 0), ch.gamma);
                        id = mul(id, add(f, mul(ch.beta, polynomial(FIXED_VALUES_BATCH, i))));
                        sigma = mul(sigma, add(f, mul(ch.beta, polynomial(FIXED_VALUES_BATCH, m + i))));
                    }
                    const auto difference = sub(sigma, id);
                    transition =
                        add(transition, p + 1 == parts ? difference : mul(ch.partition_alphas.at(p), difference));
                    previous = next;
                }
                return {mul(l0, sub(one, v)), mul(sub(sub(one, q_last), q_blind), transition),
                        mul(q_last, sub(mul(v, v), v))};
            }

            template<typename Witnesses, typename Generate>
            std::pair<var, var> verify(const Witnesses &witnesses, std::uint32_t constant_column, Generate &generate,
                                       std::size_t &row) {
                using namespace crypto3::zk::snark;
                std::array<std::uint32_t, width> wires;
                std::copy_n(witnesses.begin(), width, wires.begin());
                const power_component power(wires, plan.desc.rows_amount);
                const auto xi_n = generate(power, typename power_component::input_type {ch.xi}, row).y;
                row += power.rows_amount;
                vanishing = sub(xi_n, one);
                verify_public_inputs();
                auto consolidated = zero;
                if (openings.permutation_parts) {
                    const auto f = permutation(wires, generate, row);
                    for (std::size_t i = 0; i < f.size(); ++i) {
                        consolidated = add(consolidated, mul(ch.alphas[i], f[i]));
                    }
                }
                if (!plan.cs.lookup_gates().empty()) {
                    const auto f =
                        lookup_identities(*this, plan.cs, openings.permutation_parts, lagrange_zero(ch.xi), q_last,
                                          q_blind, ch.lookup_theta, ch.lookup_alpha, ch.h_challenge, ch.g_challenge);
                    for (std::size_t i = 0; i < f.size(); ++i) {
                        consolidated = add(consolidated, mul(ch.alphas[i + 3], f[i]));
                    }
                }
                auto sizes = gate_sizes(plan.cs);
                if (!sizes.empty()) {
                    gate_component_type gates(wires, std::array {constant_column}, std::array<std::uint32_t, 0> {},
                                              sizes);
                    typename gate_component_type::input_type args {ch.gate_theta, {}, {}};
                    for (const auto &gate : plan.cs.gates()) {
                        if (gate.constraints.empty()) {
                            continue;
                        }
                        args.selectors.push_back(column(var(gate.selector_index, 0, true, var::column_type::selector)));
                        for (const auto &expr : gate.constraints) {
                            args.constraints.push_back(evaluate(expr));
                        }
                    }
                    const auto result = generate(gates, args, row);
                    row += gates.rows_amount;
                    consolidated = add(consolidated, mul(ch.alphas[7], result.output));
                }

                // Recombine chunks in powers of xi^n, then enforce F(xi) = Z(xi) T(xi).
                const auto chunks = openings.batches.at(QUOTIENT_BATCH);
                const quotient_component quotient(witnesses, std::array {constant_column},
                                                  std::array<std::uint32_t, 0> {}, chunks - 1);
                typename quotient_component::input_type args {xi_n, {}};
                for (std::size_t i = chunks; i > 0; --i) {
                    args.coefficients.push_back(polynomial(QUOTIENT_BATCH, i - 1));
                }
                const auto t = generate(quotient, args, row).output;
                row += quotient.rows_amount;
                // The division gate also constrains Z(xi) to be invertible.
                const auto expected = divide(consolidated, vanishing);
                equal(expected, t);
                return {expected, t};
            }
        };
    };
}    // namespace nil::blueprint::components::detail
