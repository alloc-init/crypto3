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

#ifndef BLUEPRINT_COMPONENTS_PLONK_VERIFIER_DFRI_PROOF_INPUT_TYPE_HPP
#define BLUEPRINT_COMPONENTS_PLONK_VERIFIER_DFRI_PROOF_INPUT_TYPE_HPP

#include <algorithm>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <limits>
#include <map>
#include <stdexcept>
#include <utility>
#include <vector>

#include <nil/crypto3/zk/snark/arithmetization/plonk/variable.hpp>

namespace nil::blueprint::components::detail {
    // The recursive verifier opens one pair per polynomial in each binary FRI round.
    template<typename Field>
    struct dfri_component_params {
        using val = typename Field::value_type;

        dfri_component_params() = default;

        template<typename FRIParams>
        dfri_component_params(const FRIParams &other) : r(other.r), lambda(other.lambda), max_degree(other.max_degree) {
            if (other.D.empty() || !other.D.front() || other.use_grinding || other.step_list.size() != r ||
                !std::all_of(other.step_list.begin(), other.step_list.end(), [](auto step) { return step == 1; })) {
                throw std::invalid_argument("The recursive verifier requires binary FRI rounds without grinding");
            }
            domain_size = other.D.front()->size();
            omega = other.D.front()->get_domain_element(1);
        }

        std::size_t initial_path_length() const {
            if (domain_size < 4 || !std::has_single_bit(domain_size)) {
                throw std::invalid_argument("Invalid FRI domain size");
            }
            return std::bit_width(domain_size) - 2;
        }

        std::size_t final_polynomial_size() const {
            if (r == 0 || r > initial_path_length() || max_degree >= domain_size) {
                throw std::invalid_argument("Invalid FRI round count or degree bound");
            }
            return (max_degree >> r) + 1;
        }

        void check_batches(const std::map<std::size_t, std::size_t> &batch_sizes) const {
            if (lambda == 0 || batch_sizes.empty() ||
                std::any_of(batch_sizes.begin(), batch_sizes.end(),
                            [](const auto &batch) { return batch.second == 0; })) {
                throw std::invalid_argument("FRI requires queries and nonempty polynomial batches");
            }
        }

        std::size_t r = 0;
        std::size_t lambda = 0;
        val omega {};
        std::size_t domain_size = 0;
        std::size_t max_degree = 0;
    };

    template<typename Field>
    class dfri_proof_input_vars {
    public:
        using val = typename Field::value_type;
        using var = crypto3::zk::snark::plonk_variable<val>;

        dfri_proof_input_vars() = default;

        dfri_proof_input_vars(const dfri_component_params<Field> &params,
                              const std::map<std::size_t, std::size_t> &batch_sizes,
                              std::size_t evaluation_points_amount,
                              const std::map<std::pair<std::size_t, std::size_t>, std::vector<std::size_t>> &eval_map) {
            std::size_t cur = 0;
            initial_transcript_state = next_input(cur);
            for (const auto &[id, count] : batch_sizes) {
                commitments[id] = next_input(cur);
                commitments_vector.push_back(commitments.at(id));
            }
            allocate(evaluation_points, evaluation_points_amount, cur);
            for (const auto &[id, count] : batch_sizes) {
                for (std::size_t i = 0; i < count; ++i) {
                    const auto entry = eval_map.find({id, i});
                    if (entry == eval_map.end() || entry->second.empty()) {
                        throw std::invalid_argument("Missing FRI evaluation points");
                    }
                    for (const auto point : entry->second) {
                        if (point >= evaluation_points_amount) {
                            throw std::invalid_argument("FRI evaluation point index out of range");
                        }
                        evaluations.push_back(next_input(cur));
                    }
                }
            }
            allocate_fri(params, batch_sizes, cur);
        }

        // Placeholder derives its transcript and evaluation points inside the circuit.
        // The FRI suffix always starts at the caller's next public input row.
        void allocate_fri(const dfri_component_params<Field> &params,
                          const std::map<std::size_t, std::size_t> &batch_sizes, std::size_t &cur) {
            params.check_batches(batch_sizes);
            const auto depth = params.initial_path_length();
            const auto coefficients = params.final_polynomial_size();
            std::size_t polynomials = 0;
            for (const auto &[id, count] : batch_sizes) {
                polynomials += count;
            }
            std::size_t round_hashes = 0;
            for (std::size_t i = 0; i < params.r; ++i) {
                round_hashes += depth - i;
            }
            allocate(fri_roots, params.r, cur);
            allocate(final_polynomial, coefficients, cur);
            initial_proof_values.resize(params.lambda);
            merkle_tree_positions.resize(params.lambda);
            initial_proof_hashes.resize(params.lambda);
            round_proof_values.resize(params.lambda);
            round_proof_hashes.resize(params.lambda);
            for (std::size_t q = 0; q < params.lambda; ++q) {
                allocate(initial_proof_values[q], 2 * polynomials, cur);
                allocate(merkle_tree_positions[q], depth, cur);
                allocate(initial_proof_hashes[q], batch_sizes.size() * depth, cur);
                allocate(round_proof_values[q], 2 * params.r, cur);
                allocate(round_proof_hashes[q], round_hashes, cur);
            }
        }

        // Build references only after allocation, so copies never point into the source object.
        std::vector<std::reference_wrapper<var>> all_vars() {
            std::vector<std::reference_wrapper<var>> vars;
            auto append = [&](std::vector<var> &values) { vars.insert(vars.end(), values.begin(), values.end()); };
            if (initial_transcript_state.type != var::column_type::uninitialized) {
                vars.emplace_back(initial_transcript_state);
            }
            append(commitments_vector);
            append(evaluation_points);
            append(evaluations);
            append(fri_roots);
            append(final_polynomial);
            for (std::size_t q = 0; q < initial_proof_values.size(); ++q) {
                append(initial_proof_values[q]);
                append(merkle_tree_positions[q]);
                append(initial_proof_hashes[q]);
                append(round_proof_values[q]);
                append(round_proof_hashes[q]);
            }
            return vars;
        }

        var initial_transcript_state;
        std::map<std::size_t, var> commitments;
        std::vector<var> commitments_vector;
        std::vector<var> evaluation_points;
        std::vector<var> evaluations;
        std::vector<var> fri_roots;
        std::vector<var> final_polynomial;
        std::vector<std::vector<var>> initial_proof_values;
        std::vector<std::vector<var>> merkle_tree_positions;
        std::vector<std::vector<var>> initial_proof_hashes;
        std::vector<std::vector<var>> round_proof_values;
        std::vector<std::vector<var>> round_proof_hashes;

    private:
        static var next_input(std::size_t &cur) {
            if (cur > std::numeric_limits<std::int32_t>::max()) {
                throw std::invalid_argument("FRI public input row out of range");
            }
            return var(0, cur++, false, var::column_type::public_input);
        }

        static void allocate(std::vector<var> &values, std::size_t count, std::size_t &cur) {
            values.clear();
            values.reserve(count);
            for (std::size_t i = 0; i < count; ++i) {
                values.push_back(next_input(cur));
            }
        }
    };
}    // namespace nil::blueprint::components::detail

#endif
