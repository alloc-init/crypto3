#pragma once

#include <memory>
#include <optional>
#include <string_view>
#include <vector>
#include <nil/blueprint/zkevm_bbf/ethereum_l1_proof.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/ethereum_l1_transfers.hpp>
#include <nil/crypto3/zk/snark/systems/plonk/placeholder/dfri_verifier.hpp>

namespace nil {
    namespace blueprint {
        namespace bbf {
            namespace ethereum_transfer_dfri_detail {
                namespace native = ethereum_l1_proof_detail;
                using field = native::field;
                using value = field::value_type;
                template<class F, GenerationStage S>
                using step = zkevm_big_field::ethereum_l1_settlement<F, S, true, true>;
                using builder = circuit_builder<field, step>;
                using profiled_builder = circuit_builder<field, step, bool>;

                struct domains {
                    static constexpr std::string_view lpc_openings_domain =
                            "crypto3/paris-settlement-dfri/lpc-openings/v1";
                    static constexpr std::string_view fri_final_polynomial_domain =
                            "crypto3/paris-settlement-dfri/fri-final/v1";
                    static constexpr std::string_view fri_query_domain = "crypto3/paris-settlement-dfri/fri-query/v1";
                };

                struct lpc : native::lpc {
                    struct fri_type : native::lpc::fri_type {
                        using transcript_domains = domains;
                    };
                };

                using scheme = native::commitments::lpc_commitment_scheme<lpc>;
                using params = native::snark::placeholder_params<native::snark::placeholder_circuit_params<field>,
                    scheme>;
                using preprocessor = native::snark::placeholder_public_preprocessor<field, params>;
                using common = preprocessor::preprocessed_data_type::common_data_type;
                using description = native::snark::plonk_table_description<field>;
                using constraints = native::snark::plonk_constraint_system<field>;
                using statement = std::vector<std::vector<value>>;
                using aggregate = native::snark::placeholder_aggregated_proof<field, params>;
                static constexpr std::size_t max_steps = 16;
                static_assert(std::is_same_v<scheme::fri_type::transcript_domains, domains>);

                inline auto statements(const ethereum_l1_transfers_data &data, const ethereum_rlp::digest &parent,
                                       const ethereum_rlp::digest &child, std::uint64_t chain_id, std::size_t capacity,
                                       ethereum_paris_detail::precompile_capacity precompiles) {
                    auto steps = authenticate_ethereum_l1_transfers(data, parent, child, chain_id,
                                                                    std::min(capacity, max_steps), precompiles)
                            .steps;
                    if (steps.empty())
                        throw std::invalid_argument("Settlement dFRI requires a nonempty transfer block");
                    return steps;
                }

                // The native verifier reads individual z values while checking the
                // Placeholder identities. Check the trusted circuit shape before those reads.
                inline bool valid_shape(const aggregate &proof, const common &key, const constraints &cs,
                                        const lpc::fri_type::params_type &protocol, std::size_t count) {
                    const auto &parts = proof.aggregated_proof;
                    if (proof.partial_proofs.size() != count || parts.initial_proofs_per_prover.size() != count ||
                        parts.proof_of_work != 0)
                        return false;
                    const auto &fri = parts.fri_proof;
                    const auto &commitments = fri.fri_commitments_proof_part;
                    const auto &queries = fri.fri_round_proof.round_proofs;
                    if (commitments.final_polynomial.size() > 1 + (protocol.max_degree >> protocol.r) ||
                        !crypto3::zk::algorithms::valid_fri_commitment_sizes<lpc::fri_type>(
                            protocol, commitments.fri_roots.size(), commitments.final_polynomial) ||
                        queries.size() != protocol.lambda)
                        return false;
                    const auto height = std::bit_width(protocol.D[0]->size()) - 2;
                    for (const auto &rounds: queries) {
                        if (rounds.size() != protocol.r)
                            return false;
                        for (std::size_t round = 0; round < rounds.size(); ++round) {
                            if (rounds[round].y.size() != 1 || rounds[round].p.path().size() != height - round)
                                return false;
                        }
                    }
                    const auto layout = ethereum_l1_opening_layout(key, cs);
                    if (layout.empty())
                        return false;
                    for (std::size_t i = 0; i < count; ++i) {
                        const auto &commits = proof.partial_proofs[i].commitments;
                        const auto &initial = parts.initial_proofs_per_prover[i];
                        const auto &z = initial.z;
                        if (commits.size() != layout.size() - 1 || z.get_batches_num() != layout.size() ||
                            initial.initial_fri_proofs.initial_proofs.size() != protocol.lambda)
                            return false;
                        for (std::size_t batch = 0; batch < layout.size(); ++batch) {
                            if ((batch && !commits.contains(batch)) || z.get_batch_size(batch) != layout[batch].size())
                                return false;
                            for (std::size_t j = 0; j < layout[batch].size(); ++j)
                                if (z.get_poly_points_number(batch, j) != layout[batch][j])
                                    return false;
                        }
                        for (const auto &query: initial.initial_fri_proofs.initial_proofs) {
                            if (query.size() != layout.size())
                                return false;
                            for (std::size_t batch = 0; batch < layout.size(); ++batch) {
                                const auto &opening = query.at(batch);
                                if (opening.values.size() != layout[batch].size() || opening.p.path().size() != height)
                                    return false;
                                for (const auto &polynomial: opening.values)
                                    if (polynomial.size() != 1)
                                        return false;
                            }
                        }
                    }
                    return true;
                }
            } // namespace ethereum_transfer_dfri_detail

            using ethereum_l1_transfers_dfri_proof = ethereum_transfer_dfri_detail::aggregate;

            inline ethereum_l1_transfers_dfri_proof prove_ethereum_l1_transfers_dfri_with_queries(
                const ethereum_l1_transfers_data &data, const ethereum_rlp::digest &parent,
                const ethereum_rlp::digest &child,
                std::uint64_t chain_id, std::size_t capacity, ethereum_paris_detail::precompile_capacity precompiles,
                ethereum_settlement_queries query_profile) {
                using namespace ethereum_transfer_dfri_detail;
                auto inputs = statements(data, parent, child, chain_id, capacity, precompiles);
                profiled_builder b(data.codes.has_value());
                auto presets = b.get_presets();
                const auto rows = native::snark::basic_padding(presets);
                const auto protocol = native::fri(rows, query_profile);
                const auto &cs = b.get_circuit();
                scheme::transcript_type batch_transcript;
                std::vector<std::unique_ptr<scheme>> children;
                aggregate proof;
                for (auto &step: inputs) {
                    auto [assignment, component, d] = b.assign(step);
                    if (d.rows_amount != rows || !b.is_satisfied(assignment))
                        throw std::invalid_argument("Invalid settlement step assignment");
                    auto &pcs = *children.emplace_back(std::make_unique<scheme>(protocol));
                    auto pub = preprocessor::process(cs, assignment.public_table(), d, pcs, 10);
                    auto priv = native::snark::placeholder_private_preprocessor<field, params>::process(
                        cs, assignment.private_table(), d);
                    native::snark::placeholder_prover<field, params> prover(pub, std::move(priv), d, cs, pcs, true);
                    proof.partial_proofs.emplace_back(prover.process());
                    batch_transcript(prover.transcript.challenge<field>());
                }
                scheme::transcript_type shared;
                shared(batch_transcript.challenge<field>());
                const value theta = shared.challenge<field>();
                std::optional<scheme::polynomial_type> sum;
                std::size_t starting_power = 0;
                for (auto &pcs: children) {
                    auto q = pcs->prepare_combined_Q(theta, starting_power);
                    if (sum)
                        *sum += q;
                    else
                        sum = std::move(q);
                    starting_power += pcs->compute_theta_power_for_combined_Q();
                }
                auto &parts = proof.aggregated_proof;
                std::vector<value> queries;
                scheme shared_pcs(protocol);
                shared_pcs.proof_eval_FRI_proof(*sum, parts.fri_proof, queries, parts.proof_of_work, shared);
                for (auto &pcs: children)
                    parts.initial_proofs_per_prover.push_back(pcs->proof_eval_lpc_proof(queries));
                return proof;
            }

            inline bool verify_ethereum_l1_transfers_dfri_with_queries(
                const ethereum_l1_transfers_data &data, const ethereum_rlp::digest &parent,
                const ethereum_rlp::digest &child,
                std::uint64_t chain_id, std::size_t capacity, const ethereum_l1_transfers_dfri_proof &proof,
                ethereum_paris_detail::precompile_capacity precompiles, ethereum_settlement_queries query_profile) {
                using namespace ethereum_transfer_dfri_detail;
                try {
                    if (data.receipts.empty() || data.receipts.size() > std::min(capacity, max_steps) ||
                        proof.partial_proofs.size() != data.receipts.size())
                        return false;
                    auto inputs = statements(data, parent, child, chain_id, capacity, precompiles);
                    profiled_builder b(data.codes.has_value());
                    auto table = b.get_presets();
                    auto d = std::make_shared<description>(table.get_description());
                    d->usable_rows_amount = table.rows_amount();
                    d->rows_amount = native::snark::basic_padding(table);
                    const auto protocol = native::fri(d->rows_amount, query_profile);
                    scheme setup(protocol);
                    auto cs = std::make_shared<constraints>(b.get_circuit());
                    auto key = preprocessor::process(*cs, table.public_table(), *d, setup, 10).common_data;
                    const auto count = inputs.size();
                    if (!valid_shape(proof, *key, *cs, protocol, count))
                        return false;
                    std::vector<std::shared_ptr<common>> keys(count, key);
                    std::vector<std::shared_ptr<description>> descriptions(count, d);
                    std::vector<std::shared_ptr<constraints>> systems(count, cs);
                    std::vector<std::shared_ptr<scheme>> children;
                    std::vector<std::shared_ptr<statement>> ordered;
                    for (auto &step: inputs) {
                        children.push_back(std::make_shared<scheme>(protocol));
                        auto &public_input = *ordered.emplace_back(std::make_shared<statement>(1));
                        step.visit([&](const value &v) { public_input.front().push_back(v); });
                    }
                    return native::snark::placeholder_dfri_verifier<field, params>::process(
                        keys, proof, descriptions, systems,
                        children, ordered);
                } catch (const std::exception &) {
                    return false;
                }
            }

            inline ethereum_l1_transfers_dfri_proof prove_ethereum_l1_transfers_dfri(
                const ethereum_l1_transfers_data &data, const ethereum_rlp::digest &parent,
                const ethereum_rlp::digest &child,
                std::uint64_t chain_id, std::size_t capacity,
                ethereum_paris_detail::precompile_capacity precompiles = {}) {
                return prove_ethereum_l1_transfers_dfri_with_queries(data, parent, child, chain_id, capacity,
                                                                     precompiles,
                                                                     ethereum_settlement_queries::standard);
            }

            inline bool verify_ethereum_l1_transfers_dfri(const ethereum_l1_transfers_data &data,
                                                          const ethereum_rlp::digest &parent,
                                                          const ethereum_rlp::digest &child,
                                                          std::uint64_t chain_id, std::size_t capacity,
                                                          const ethereum_l1_transfers_dfri_proof &proof,
                                                          ethereum_paris_detail::precompile_capacity precompiles = {}) {
                return verify_ethereum_l1_transfers_dfri_with_queries(data, parent, child, chain_id, capacity, proof,
                                                                      precompiles,
                                                                      ethereum_settlement_queries::standard);
            }
        }
    }
} // namespace nil::blueprint::bbf
