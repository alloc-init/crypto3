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
// @file Object, that helps to transform placeholder proof to public input column for recursive circuit
//---------------------------------------------------------------------------//
#pragma once

#include <algorithm>
#include <bit>
#include <cstddef>
#include <functional>
#include <map>
#include <stdexcept>
#include <utility>
#include <vector>

#include <nil/crypto3/zk/snark/systems/plonk/placeholder/verifier.hpp>
#include <nil/blueprint/components/systems/snark/plonk/verifier/dfri_proof_input_vars.hpp>

namespace nil::blueprint::components::detail {
    // The native verifier determines the rotations and the order in which LPC opens
    // them. Evaluating its schedule at one gives the multipliers of the challenge xi.
    template<typename Params>
    struct placeholder_openings {
        using field_type = typename Params::field_type;
        using value_type = typename field_type::value_type;
        using preprocessor = crypto3::zk::snark::placeholder_public_preprocessor<field_type, Params>;
        using common_data_type = typename preprocessor::preprocessed_data_type::common_data_type;
        using fri_params_type = typename Params::commitment_scheme_params_type;
        using polynomial = std::pair<std::size_t, std::size_t>;

        std::map<std::size_t, std::size_t> batches;
        std::map<polynomial, std::vector<std::size_t>> eval_map;
        std::map<polynomial, std::size_t> offsets;
        std::vector<value_type> rotations;
        std::vector<std::size_t> public_input_sizes;
        std::size_t rows_amount;
        std::size_t permutation_parts;

        placeholder_openings(const typename Params::constraint_system_type &cs, const common_data_type &data,
                             const fri_params_type &fri) :
            public_input_sizes(cs.public_input_sizes()), rows_amount(data.desc.rows_amount),
            permutation_parts(data.permutation_parts) {
            using namespace crypto3::zk::snark;
            const auto &desc = data.desc;
            if (!std::has_single_bit(rows_amount) || !data.basic_domain || data.basic_domain->size() != rows_amount ||
                data.columns_rotations.size() != desc.table_width() || data.max_quotient_chunks == 1 ||
                permutation_parts !=
                    preprocessor::permutation_partitions_num(data.permuted_columns.size(), data.max_quotient_chunks) ||
                cs.copy_constraints().empty() != (permutation_parts == 0)) {
                throw std::invalid_argument("Placeholder circuit and preprocessing data disagree");
            }
            if (public_input_sizes.empty()) {
                public_input_sizes.assign(desc.public_input_columns, rows_amount);
            }
            if (public_input_sizes.size() != desc.public_input_columns ||
                std::any_of(public_input_sizes.begin(), public_input_sizes.end(),
                            [&](std::size_t size) { return size > rows_amount; })) {
                throw std::invalid_argument("Invalid Placeholder public input sizes");
            }

            const auto permuted = data.permuted_columns.size();
            const auto fixed = 2 * permuted + 2 + desc.constant_columns + desc.selector_columns;
            if (!data.commitment_scheme_data.contains(FIXED_VALUES_BATCH) ||
                data.commitment_scheme_data.at(FIXED_VALUES_BATCH).size() != fixed) {
                throw std::invalid_argument("Incorrect number of fixed Placeholder evaluations");
            }
            batches[FIXED_VALUES_BATCH] = fixed;
            batches[VARIABLE_VALUES_BATCH] = desc.witness_columns + desc.public_input_columns;

            // Match placeholder_prover::quotient_polynomial_split_dfs. The quotient has
            // ceil(degree * (rows_amount - 1) / rows_amount) chunks before applying the cap.
            const auto degree = std::max<std::size_t>(
                {permuted + 2, cs.lookup_poly_degree_bound() + 1, std::size_t(data.max_gates_degree) + 1});
            const auto chunks = degree - degree / rows_amount;
            batches[QUOTIENT_BATCH] =
                data.max_quotient_chunks ? std::min<std::size_t>(chunks, data.max_quotient_chunks) : chunks;
            if (permutation_parts) {
                batches[PERMUTATION_BATCH] = permutation_parts;
            }
            const bool lookups = !cs.lookup_gates().empty();
            if (lookups) {
                std::size_t inputs = 0, options = 0;
                for (const auto &gate : cs.lookup_gates()) {
                    inputs += gate.constraints.size();
                }
                for (const auto &table : cs.lookup_tables()) {
                    options += table.lookup_options.size();
                }
                if (!inputs || !options) {
                    throw std::invalid_argument("Placeholder lookups require inputs and table options");
                }
                // The permutation batch also contains U, H per input and G per table option.
                batches[PERMUTATION_BATCH] = permutation_parts + 1 + inputs + options;
                batches[LOOKUP_BATCH] = options;
            }
            typename Params::commitment_scheme_type scheme(fri);
            for (const auto &[id, size] : batches) {
                scheme.set_batch_size(id, size);
            }
            placeholder_verifier<field_type, Params>::generate_evaluation_points(scheme, data, cs, data.desc,
                                                                                 value_type::one(), lookups);
            std::size_t offset = 0;
            for (const auto &[batch, polys] : scheme._points) {
                for (std::size_t i = 0; i < polys.size(); ++i) {
                    offsets[{batch, i}] = offset;
                    offset += polys[i].size();
                    auto &ids = eval_map[{batch, i}];
                    for (const auto &multiplier : polys[i]) {
                        const auto it = std::find(rotations.begin(), rotations.end(), multiplier);
                        ids.push_back(it - rotations.begin());
                        if (it == rotations.end()) {
                            rotations.push_back(multiplier);
                        }
                    }
                }
            }
            // LPC opens every fixed polynomial once more at the preprocessing challenge eta.
            for (std::size_t i = 0; i < batches.at(FIXED_VALUES_BATCH); ++i) {
                eval_map.at({FIXED_VALUES_BATCH, i}).push_back(rotations.size());
            }
        }
    };

    template<typename Params>
    struct placeholder_proof_input_type {
        using field_type = typename Params::field_type;
        using var = crypto3::zk::snark::plonk_variable<typename field_type::value_type>;
        using openings_type = placeholder_openings<Params>;

        dfri_proof_input_vars<field_type> lpc;
        std::vector<std::vector<var>> public_inputs;

        placeholder_proof_input_type(const openings_type &openings, const dfri_component_params<field_type> &fri,
                                     std::size_t start = 0) {
            using namespace crypto3::zk::snark;
            std::size_t cur = start;
            for (const auto &[id, count] : openings.batches) {
                if (id != FIXED_VALUES_BATCH) {
                    lpc.commitments_vector.emplace_back(0, cur++, false, var::column_type::public_input);
                }
            }
            for (const auto &[key, points] : openings.eval_map) {
                // Fixed-batch openings at eta belong to the verification key.
                const auto count = points.size() - (key.first == FIXED_VALUES_BATCH);
                for (std::size_t i = 0; i < count; ++i) {
                    lpc.evaluations.emplace_back(0, cur++, false, var::column_type::public_input);
                }
            }
            lpc.allocate_fri(fri, openings.batches, cur);
            for (const auto size : openings.public_input_sizes) {
                auto &column = public_inputs.emplace_back();
                column.reserve(size);
                for (std::size_t i = 0; i < size; ++i) {
                    column.emplace_back(0, cur++, false, var::column_type::public_input);
                }
            }
        }

        std::vector<std::reference_wrapper<var>> all_vars() {
            auto vars = lpc.all_vars();
            for (auto &column : public_inputs) {
                vars.insert(vars.end(), column.begin(), column.end());
            }
            return vars;
        }
    };
}    // namespace nil::blueprint::components::detail
