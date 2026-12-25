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
// @file Placeholder verifier circuit component
//---------------------------------------------------------------------------//

#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <functional>
#include <vector>

#include <nil/blueprint/components/algebra/fields/plonk/multiplication_by_constant.hpp>
#include <nil/blueprint/components/systems/snark/plonk/verifier/dfri_verifier.hpp>
#include <nil/blueprint/components/systems/snark/plonk/verifier/identities.hpp>
#include <nil/blueprint/components/systems/snark/plonk/verifier/proof_input_type.hpp>
#include <nil/blueprint/components/systems/snark/plonk/verifier/proof_wrapper.hpp>

namespace nil::blueprint::components {
    // Reproduce the Placeholder transcript and verify its LPC openings. The source
    // circuit's PLONK identities are checked separately by the native verifier.
    template<typename Field, typename Params, typename Layout = witness_layout::flexible>
    class plonk_verifier : public plonk_component<Field> {
    public:
        using component_type = plonk_component<Field>;
        using layout_type = Layout;
        using var = typename component_type::var;
        using value_type = typename Field::value_type;
        using openings_type = detail::placeholder_openings<Params>;
        using common_data_type = typename openings_type::common_data_type;
        using fri_params_type = typename openings_type::fri_params_type;
        using constraint_system_type = typename Params::constraint_system_type;
        using dfri_component_type = plonk_dfri_verifier<Field, Layout>;
        using poseidon_component_type = typename dfri_component_type::poseidon_component_type;
        using input_type = detail::placeholder_proof_input_type<Params>;

        using identities_type = detail::placeholder_identities<Params>;
        struct result_type {
            var evaluation_challenge, expected_quotient, opened_quotient;
            std::vector<std::reference_wrapper<var>> all_vars() {
                return {evaluation_challenge, expected_quotient, opened_quotient};
            }
        };

        // In addition to the direct gates, finalizing batches can require a selector
        // for each of swap, addition, subtraction, multiplication and division.
        static constexpr std::size_t max_batch_selectors = 5;

        static plonk_component_manifest get_manifest() {
            return dfri_component_type::get_manifest();
        }

        static gate_manifest get_gate_manifest(std::size_t width, const Params &, const constraint_system_type &cs,
                                               const common_data_type &data, const fri_params_type &fri) {
            const openings_type points(cs, data, fri);
            // The transcript uses the same Poseidon gates as the nested verifier.
            auto gates = dfri_component_type::get_gate_manifest(width, fri, points.batches, points.rotations.size() + 1,
                                                                points.eval_map);
            gates.merge_with(plonk_mul_by_constant<Field>::get_gate_manifest(2));
            identities_type::add_gates(gates, cs, data, points);
            return gates;
        }

        static std::size_t transcript_rows(std::size_t width, const openings_type &points) {
            // eta, optional permutation and lookup challenges, gate theta, eight alphas, xi.
            const auto permutations = 11 + (points.permutation_parts ? points.permutation_parts + 1 : 0) +
                                      (points.batches.contains(crypto3::zk::snark::LOOKUP_BATCH) ? 4 : 0);
            const auto rows = permutations * poseidon_component_type::get_rows_amount(width);
            // The constants share these rows: zero, both VK words and the fixed evaluations at eta.
            return std::max(rows, std::size_t(3) + points.batches.at(crypto3::zk::snark::FIXED_VALUES_BATCH));
        }

        static std::size_t get_rows_amount(std::size_t width, const Params &, const constraint_system_type &cs,
                                           const common_data_type &data, const fri_params_type &fri) {
            const openings_type points(cs, data, fri);
            return transcript_rows(width, points) + points.rotations.size() - 1 +
                   identities_type::rows(cs, data, points) +
                   dfri_component_type::get_rows_amount(width, fri, points.batches, points.rotations.size() + 1,
                                                        points.eval_map);
        }

        const openings_type openings;
        const identities_type identities;
        const dfri_component_type dfri;
        const std::size_t rows_amount;
        const value_type circuit_hash, fixed_commitment;
        const std::vector<value_type> fixed_values;

        template<typename Witnesses, typename Constants, typename PublicInputs>
        plonk_verifier(Witnesses witnesses, Constants constants, PublicInputs public_inputs, const Params &,
                       const constraint_system_type &cs, const common_data_type &data, const fri_params_type &fri) :
            component_type(witnesses, constants, public_inputs, get_manifest(), Layout {}), openings(cs, data, fri),
            identities(cs, data), dfri(this->_W, constants, public_inputs, fri, openings.batches,
                                       openings.rotations.size() + 1, openings.eval_map),
            rows_amount(transcript_rows(this->witness_amount(), openings) + openings.rotations.size() - 1 +
                        identities_type::rows(cs, data, openings) + dfri.rows_amount),
            circuit_hash(data.vk.constraint_system_with_params_hash), fixed_commitment(data.vk.fixed_values_commitment),
            fixed_values(data.commitment_scheme_data.at(crypto3::zk::snark::FIXED_VALUES_BATCH)) {
        }

        // Use the same transcript, allocation and opening order in both generation stages.
        template<typename Generate>
        result_type generate(assignment<crypto3::zk::snark::plonk_constraint_system<Field>> &table,
                             const input_type &input, std::size_t start, circuit<constraint_system_type> *bp,
                             Generate generate_component) const {
            using namespace crypto3::zk::snark;
            auto constant = [&](std::size_t offset, const value_type &value) {
                table.constant(this->C(0), start + offset) = value;
                return var(this->C(0), start + offset, false, var::column_type::constant);
            };
            const auto zero = constant(0, value_type::zero());
            const auto vk = constant(1, circuit_hash);
            const auto fixed = constant(2, fixed_commitment);
            auto proof = input.lpc;
            if (proof.commitments_vector.size() + 1 != openings.batches.size() || !proof.evaluation_points.empty()) {
                throw std::invalid_argument("Invalid Placeholder opening inputs");
            }
            proof.commitments_vector.insert(proof.commitments_vector.begin(), fixed);
            std::size_t root = 0;
            for (const auto &[id, count] : openings.batches) {
                proof.commitments[id] = proof.commitments_vector.at(root++);
            }

            std::size_t row = start;
            auto permute = [&](var state, var left, var right) {
                typename poseidon_component_type::input_type block {{state, left, right}};
                auto result = generate_component(dfri.poseidon_instance, block, row);
                row += dfri.poseidon_instance.rows_amount;
                return result.output_state.back();
            };
            const auto eta = permute(zero, vk, fixed);
            typename identities_type::challenges ch;
            auto state = eta;
            auto pending = proof.commitments.at(VARIABLE_VALUES_BATCH);
            auto squeeze = [&]() {
                state = permute(state, pending, zero);
                pending = zero;
                return state;
            };
            if (openings.permutation_parts) {
                ch.beta = squeeze();
                ch.gamma = squeeze();
                for (std::size_t i = 1; i < openings.permutation_parts; ++i) {
                    ch.partition_alphas.push_back(squeeze());
                }
            }
            if (openings.batches.contains(LOOKUP_BATCH)) {
                ch.lookup_theta = squeeze();
                pending = proof.commitments.at(LOOKUP_BATCH);
                ch.lookup_alpha = squeeze();
                ch.h_challenge = squeeze();
                ch.g_challenge = squeeze();
            }
            if (openings.batches.contains(PERMUTATION_BATCH)) {
                pending = proof.commitments.at(PERMUTATION_BATCH);
            }
            ch.gate_theta = squeeze();
            for (auto &alpha : ch.alphas) {
                alpha = squeeze();
            }
            pending = proof.commitments.at(QUOTIENT_BATCH);
            ch.xi = squeeze();
            const auto xi = ch.xi;
            proof.initial_transcript_state = xi;

            row = start + transcript_rows(this->witness_amount(), openings);
            for (const auto &rotation : openings.rotations) {
                if (rotation == value_type::one()) {
                    proof.evaluation_points.push_back(xi);
                } else {
                    const plonk_mul_by_constant<Field> multiply({this->W(0), this->W(1)}, {this->C(0)}, {}, rotation);
                    auto result =
                        generate_component(multiply, typename plonk_mul_by_constant<Field>::input_type {xi}, row);
                    proof.evaluation_points.push_back(result.output);
                    row += multiply.rows_amount;
                }
            }
            proof.evaluation_points.push_back(eta);

            // The proof stores values in each polynomial's local rotation order.
            // The dFRI linear check consumes them in global evaluation-point order.
            proof.evaluations.clear();
            std::size_t offset = 0;
            for (const auto &[key, ids] : openings.eval_map) {
                std::vector<std::pair<std::size_t, var>> evaluations;
                for (auto id : ids) {
                    const auto value = id == openings.rotations.size() ?
                                           constant(3 + key.second, fixed_values.at(key.second)) :
                                           input.lpc.evaluations.at(offset++);
                    evaluations.emplace_back(id, value);
                }
                std::sort(evaluations.begin(), evaluations.end(),
                          [](const auto &a, const auto &b) { return a.first < b.first; });
                for (const auto &[id, value] : evaluations) {
                    proof.evaluations.push_back(value);
                }
            }
            if (offset != input.lpc.evaluations.size()) {
                throw std::invalid_argument("Unexpected Placeholder opening claims");
            }
            typename identities_type::evaluation eval(identities, openings, input, ch, table, bp);
            const auto [expected, opened] = eval.verify(this->_W, this->C(0), generate_component, row);
            generate_component(dfri, proof, row);
            return {xi, expected, opened};
        }
    };

    template<typename Field, typename Params, typename Layout>
    typename plonk_verifier<Field, Params, Layout>::result_type
        generate_assignments(const plonk_verifier<Field, Params, Layout> &component,
                             assignment<crypto3::zk::snark::plonk_constraint_system<Field>> &table,
                             const typename plonk_verifier<Field, Params, Layout>::input_type &input,
                             std::uint32_t start) {
        return component.generate(table, input, start, nullptr,
                                  [&](const auto &part, const auto &values, std::size_t row) {
                                      return generate_assignments(part, table, values, row);
                                  });
    }

    template<typename Field, typename Params, typename Layout>
    typename plonk_verifier<Field, Params, Layout>::result_type
        generate_circuit(const plonk_verifier<Field, Params, Layout> &component,
                         circuit<crypto3::zk::snark::plonk_constraint_system<Field>> &bp,
                         assignment<crypto3::zk::snark::plonk_constraint_system<Field>> &table,
                         const typename plonk_verifier<Field, Params, Layout>::input_type &input, std::uint32_t start) {
        return component.generate(table, input, start, &bp, [&](const auto &part, const auto &values, std::size_t row) {
            return generate_circuit(part, bp, table, values, row);
        });
    }
}    // namespace nil::blueprint::components
