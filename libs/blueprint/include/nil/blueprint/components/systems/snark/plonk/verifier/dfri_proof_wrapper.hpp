//---------------------------------------------------------------------------//
// Copyright (c) 2024 Valeh Farzaliyev <estoniaa@nil.foundation>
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

#ifndef BLUEPRINT_COMPONENTS_PLONK_VERIFIER_DFRI_PROOF_WRAPPER_HPP
#define BLUEPRINT_COMPONENTS_PLONK_VERIFIER_DFRI_PROOF_WRAPPER_HPP

#include <cstddef>
#include <map>
#include <stdexcept>
#include <vector>

#include <nil/blueprint/components/systems/snark/plonk/verifier/dfri_proof_input_vars.hpp>

namespace nil::blueprint::components::detail {
    template<typename Field>
    class dfri_proof_wrapper {
        using val = typename Field::value_type;

    public:
        dfri_proof_wrapper() = default;

        template<typename Proof>
        dfri_proof_wrapper(val initial_state, const std::map<std::size_t, val> &commitments,
                           const std::vector<val> &evaluation_points, const Proof &proof,
                           const dfri_component_params<Field> &params) {
            const auto batch_sizes = proof.z.get_batch_info();
            if (commitments.size() != batch_sizes.size()) {
                throw std::invalid_argument("FRI commitment count does not match the polynomial batches");
            }
            full_input.push_back(initial_state);
            for (const auto &[id, commitment] : commitments) {
                if (!batch_sizes.contains(id)) {
                    throw std::invalid_argument("Unknown FRI commitment batch");
                }
                full_input.push_back(commitment);
            }
            full_input.insert(full_input.end(), evaluation_points.begin(), evaluation_points.end());
            for (const auto &[id, count] : batch_sizes) {
                for (const auto &values : proof.z.get(id)) {
                    if (values.empty() || values.size() > evaluation_points.size()) {
                        throw std::invalid_argument("Invalid number of polynomial evaluations");
                    }
                    full_input.insert(full_input.end(), values.begin(), values.end());
                }
            }
            append_fri(full_input, proof.fri_proof, params, batch_sizes);
        }

        // Match dfri_proof_input_vars::allocate_fri for both standalone and Placeholder proofs.
        template<typename FRIProof>
        static void append_fri(std::vector<val> &out, const FRIProof &proof, const dfri_component_params<Field> &params,
                               const std::map<std::size_t, std::size_t> &batch_sizes) {
            params.check_batches(batch_sizes);
            const auto coefficients = params.final_polynomial_size();
            const auto depth = params.initial_path_length();
            if (proof.fri_roots.size() != params.r || proof.query_proofs.size() != params.lambda ||
                proof.final_polynomial.empty() || proof.final_polynomial.size() > coefficients) {
                throw std::invalid_argument("FRI commitment dimensions do not match the circuit");
            }
            for (const auto &query : proof.query_proofs) {
                if (query.initial_proof.size() != batch_sizes.size() || query.round_proofs.size() != params.r) {
                    throw std::invalid_argument("Unexpected FRI batch or round count");
                }
                const auto leaf = query.initial_proof.begin()->second.p.leaf_index();
                if (leaf >= params.domain_size / 2) {
                    throw std::invalid_argument("FRI leaf index outside the initial tree");
                }
                for (const auto &[id, initial] : query.initial_proof) {
                    const auto batch = batch_sizes.find(id);
                    if (batch == batch_sizes.end() || initial.values.size() != batch->second) {
                        throw std::invalid_argument("Unexpected FRI initial polynomial batch");
                    }
                    for (const auto &values : initial.values) {
                        check_pair(values);
                    }
                    check_path(initial.p, depth, leaf);
                }
                for (std::size_t i = 0; i < params.r; ++i) {
                    const auto &round = query.round_proofs[i];
                    check_pair(round.y);
                    // Each fold drops the highest bit of the preceding leaf index.
                    check_path(round.p, depth - i, leaf % ((params.domain_size / 2) >> i));
                }
            }

            out.insert(out.end(), proof.fri_roots.begin(), proof.fri_roots.end());
            out.insert(out.end(), proof.final_polynomial.begin(), proof.final_polynomial.end());
            out.insert(out.end(), coefficients - proof.final_polynomial.size(), val::zero());
            for (const auto &query : proof.query_proofs) {
                for (const auto &[id, initial] : query.initial_proof) {
                    for (const auto &values : initial.values) {
                        out.insert(out.end(), values.front().begin(), values.front().end());
                    }
                }
                // Initial paths share these positions. Later rounds use shorter prefixes.
                for (const auto &layer : query.initial_proof.begin()->second.p.path()) {
                    out.emplace_back(layer.front().position());
                }
                for (const auto &[id, initial] : query.initial_proof) {
                    for (const auto &layer : initial.p.path()) {
                        out.push_back(layer.front().hash());
                    }
                }
                for (const auto &round : query.round_proofs) {
                    out.insert(out.end(), round.y.front().begin(), round.y.front().end());
                }
                for (const auto &round : query.round_proofs) {
                    for (const auto &layer : round.p.path()) {
                        out.push_back(layer.front().hash());
                    }
                }
            }
        }

        const std::vector<val> &vector() const {
            return full_input;
        }

    private:
        template<typename Values>
        static void check_pair(const Values &values) {
            if (values.size() != 1 || values.front().size() != 2) {
                throw std::invalid_argument("Expected one pair of FRI evaluations");
            }
        }

        template<typename MerkleProof>
        static void check_path(const MerkleProof &proof, std::size_t depth, std::size_t leaf) {
            if (proof.path().size() != depth || proof.leaf_index() != leaf) {
                throw std::invalid_argument("Inconsistent FRI Merkle path depth or index");
            }
            for (const auto &layer : proof.path()) {
                // A sibling's position is the complement of the queried leaf's bit.
                if (layer.size() != 1 || layer.front().position() != 1 - (leaf & 1)) {
                    throw std::invalid_argument("Inconsistent FRI Merkle sibling position");
                }
                leaf >>= 1;
            }
        }

        std::vector<val> full_input;
    };
}    // namespace nil::blueprint::components::detail

#endif
