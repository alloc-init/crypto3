#pragma once

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <numeric>
#include <tuple>
#include <vector>

namespace nil {
    namespace blueprint {
        namespace bbf {
            template<typename Common, typename Constraints>
            std::vector<std::vector<std::size_t>> ethereum_l1_opening_layout(
                const Common &common, const Constraints &cs) {
                const auto &desc = common.desc;
                const auto special = 2 * common.permuted_columns.size() + 2;
                const auto variables = desc.witness_columns + desc.public_input_columns;
                const auto fixed_columns = desc.constant_columns + desc.selector_columns;
                std::size_t lookup_inputs = 0, lookup_options = 0;
                for (const auto &gate: cs.lookup_gates())
                    lookup_inputs += gate.constraints.size();
                for (const auto &table: cs.lookup_tables())
                    lookup_options += table.lookup_options.size();
                const std::array<std::size_t, 5> widths{
                    special + fixed_columns, variables,
                    common.permutation_parts + 1 + lookup_inputs + lookup_options,
                    common.max_quotient_chunks, lookup_options
                };
                if (common.columns_rotations.size() != variables + fixed_columns)
                    return {};
                std::vector<std::vector<std::size_t>> layout(widths.size());
                for (std::size_t batch = 0; batch < widths.size(); ++batch) {
                    for (std::size_t k = 0; k < widths[batch]; ++k) {
                        std::size_t count = 1;
                        if (batch == 0) {
                            if (k >= special)
                                count = common.columns_rotations[variables + k - special].size();
                            else if (k >= special - 2)
                                count = 2;
                        } else if (batch == 1)
                            count = common.columns_rotations[k].size();
                        else if (batch == 2 && (k == 0 || k == common.permutation_parts))
                            count = 2;
                        layout[batch].push_back(count);
                    }
                }
                return layout;
            }

            // Check the BN254/Keccak binary LPC wire layout before the generic decoder
            // uses serialized counts, positions and FRI steps to construct algebraic objects.
            template<typename Encoded, typename Common, typename Constraints, typename Protocol>
            bool valid_ethereum_l1_proof_shape(const Encoded &packed, const Common &common, const Constraints &cs,
                                               const Protocol &protocol) {
                const auto &commitments = std::get<0>(packed.value()).value();
                const auto hash_width = [](const auto &node) { return node.value().size() == 32; };
                if (commitments.size() != 4 || !std::ranges::all_of(commitments, hash_width))
                    return false;

                const auto &evaluation = std::get<0>(std::get<1>(packed.value()).value()).value();
                const auto &z = std::get<0>(evaluation).value();
                const auto &fri = std::get<1>(evaluation).value();
                const auto &batch_info = std::get<1>(z).value();
                const auto &points = std::get<2>(z).value();
                const auto layout = ethereum_l1_opening_layout(common, cs);
                if (layout.empty())
                    return false;
                std::array<std::size_t, 5> widths{};
                for (std::size_t batch = 0; batch < widths.size(); ++batch)
                    widths[batch] = layout[batch].size();
                const auto polynomials = std::accumulate(widths.begin(), widths.end(), std::size_t{0});
                if (batch_info.size() != 2 * widths.size() || points.size() != polynomials)
                    return false;

                // Rotations follow placeholder_verifier::generate_evaluation_points.
                std::size_t polynomial = 0, openings = 0;
                for (std::size_t batch = 0; batch < widths.size(); ++batch) {
                    if (batch_info[2 * batch].value() != batch || batch_info[2 * batch + 1].value() != widths[batch])
                        return false;
                    for (std::size_t k = 0; k < widths[batch]; ++k) {
                        const auto count = layout[batch][k];
                        if (points[polynomial++].value() != count)
                            return false;
                        openings += count;
                    }
                }
                if (std::get<0>(z).value().size() != openings)
                    return false;

                const auto &roots = std::get<0>(fri).value();
                const auto &steps = std::get<1>(fri).value();
                const auto &initial = std::get<4>(fri).value();
                const auto &folds = std::get<5>(fri).value();
                const auto &last = std::get<6>(fri).value();
                const auto rounds = protocol.step_list.size();
                if ((protocol.lambda != 64 && protocol.lambda != 192) || protocol.use_grinding || rounds == 0 ||
                    steps.size() != rounds || roots.size() != rounds || !std::ranges::all_of(roots, hash_width))
                    return false;
                for (std::size_t r = 0; r < rounds; ++r)
                    if (protocol.step_list[r] != 1 || steps[r].value() != protocol.step_list[r])
                        return false;
                const auto leaves = protocol.D.front()->size() / 2;
                if (!std::has_single_bit(leaves) || rounds > std::bit_width(leaves) ||
                    std::get<2>(fri).value().size() != 2 * protocol.lambda * polynomials ||
                    std::get<3>(fri).value().size() != 2 * protocol.lambda * rounds ||
                    initial.size() != protocol.lambda * widths.size() || folds.size() != protocol.lambda * rounds ||
                    last.empty() || last.size() > 1 + (protocol.max_degree >> rounds) || std::get<7>(fri).value() != 0)
                    return false;

                auto valid_path = [&](const auto &proof, std::size_t leaf_count, std::size_t index) {
                    const auto &fields = proof.value();
                    const auto &path = std::get<2>(fields).value();
                    if (index >= leaf_count || std::get<0>(fields).value() != index || !hash_width(std::get<1>(fields))
                        ||
                        path.size() != std::bit_width(leaf_count) - 1)
                        return false;
                    for (const auto &layer: path) {
                        if (layer.value().size() != 1)
                            return false;
                        const auto &sibling = layer.value().front().value();
                        if (std::get<0>(sibling).value() != ((index & 1u) ^ 1u) || !hash_width(std::get<1>(sibling)))
                            return false;
                        index >>= 1;
                    }
                    return true;
                };
                for (std::size_t query = 0; query < protocol.lambda; ++query) {
                    const auto index = std::get<0>(initial[query * widths.size()].value()).value();
                    for (std::size_t batch = 0; batch < widths.size(); ++batch) {
                        const auto &path = initial[query * widths.size() + batch];
                        if (!valid_path(path, leaves, index))
                            return false;
                        const auto &root = std::get<1>(path.value()).value();
                        for (std::size_t j = 0; j < root.size(); ++j) {
                            const auto byte =
                                    batch == 0 ?
                                        common.commitments.fixed_values[j] :
                                        commitments[batch - 1].value()[j].value();
                            if (root[j].value() != byte)
                                return false;
                        }
                    }
                    for (std::size_t round = 0; round < rounds; ++round) {
                        const auto &path = folds[query * rounds + round];
                        const auto count = leaves >> round;
                        if (!valid_path(path, count, index % count))
                            return false;
                        const auto &root = std::get<1>(path.value()).value();
                        for (std::size_t j = 0; j < root.size(); ++j)
                            if (root[j].value() != roots[round].value()[j].value())
                                return false;
                    }
                }
                return true;
            }
        }
    }
} // namespace nil::blueprint::bbf
