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
#include <cstddef>
#include <stdexcept>
#include <vector>

#include <nil/blueprint/components/systems/snark/plonk/verifier/dfri_proof_wrapper.hpp>
#include <nil/blueprint/components/systems/snark/plonk/verifier/proof_input_type.hpp>

namespace nil::blueprint::components::detail {
    template<typename Params>
    class placeholder_proof_wrapper {
        using field_type = typename Params::field_type;
        using value_type = typename field_type::value_type;
        using proof_type = crypto3::zk::snark::placeholder_proof<field_type, Params>;
        std::vector<value_type> values;

    public:
        placeholder_proof_wrapper(const placeholder_openings<Params> &openings,
                                  const dfri_component_params<field_type> &fri, const proof_type &proof,
                                  const std::vector<std::vector<value_type>> &public_inputs = {}) {
            using namespace crypto3::zk::snark;
            const auto &lpc = proof.eval_proof.eval_proof;
            if (public_inputs.size() != openings.public_input_sizes.size()) {
                throw std::invalid_argument("Incorrect number of Placeholder public input columns");
            }
            if (proof.commitments.size() + 1 != openings.batches.size() || lpc.z.get_batch_info() != openings.batches) {
                throw std::invalid_argument("Placeholder proof batches disagree with the circuit");
            }
            for (const auto &[id, count] : openings.batches) {
                if (id != FIXED_VALUES_BATCH) {
                    if (!proof.commitments.contains(id)) {
                        throw std::invalid_argument("Missing Placeholder commitment");
                    }
                    values.push_back(proof.commitments.at(id));
                }
            }
            for (const auto &[key, points] : openings.eval_map) {
                const auto [batch, poly] = key;
                const auto count = points.size() - (batch == FIXED_VALUES_BATCH);
                if (lpc.z.get_poly_points_number(batch, poly) != count) {
                    throw std::invalid_argument("Incorrect number of Placeholder opening claims");
                }
                for (std::size_t i = 0; i < count; ++i) {
                    values.push_back(lpc.z.get(batch, poly, i));
                }
            }
            dfri_proof_wrapper<field_type>::append_fri(values, lpc.fri_proof, fri, openings.batches);
            // Native assignments can include the zero padding through the end of the source table.
            for (std::size_t i = 0; i < public_inputs.size(); ++i) {
                const auto &column = public_inputs[i];
                const auto size = openings.public_input_sizes[i];
                const auto used = std::min(size, column.size());
                if (column.size() > openings.rows_amount ||
                    std::any_of(column.begin() + used, column.end(),
                                [](const auto &value) { return value != value_type::zero(); })) {
                    throw std::invalid_argument("Invalid Placeholder public input padding");
                }
                values.insert(values.end(), column.begin(), column.begin() + used);
                values.insert(values.end(), size - used, value_type::zero());
            }
        }

        const std::vector<value_type> &vector() const {
            return values;
        }
    };
}    // namespace nil::blueprint::components::detail
