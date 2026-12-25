#pragma once

#include <nil/blueprint/zkevm_bbf/ethereum_l1_transfers_dfri.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/ethereum_l1_transfers.hpp>

namespace nil {
    namespace blueprint {
        namespace bbf {
            using ethereum_transfers_builder =
            circuit_builder<ethereum_l1_field, zkevm_big_field::ethereum_l1_transfers, std::size_t>;
            using ethereum_profiled_transfers_builder =
            circuit_builder<ethereum_l1_field, zkevm_big_field::ethereum_l1_transfers, std::size_t, bool>;
            // The FRI proof grows with the logarithm of the number of settlement rows.
            // This is a verifier input-size budget, independent of Ethereum's gas rules.
            inline constexpr std::size_t max_ethereum_transfer_batch_proof_bytes = 16 * 1024 * 1024;

            inline ethereum_rlp::bytes prove_ethereum_l1_transfers(const ethereum_l1_transfers_data &data,
                                                                   const ethereum_rlp::digest &parent,
                                                                   const ethereum_rlp::digest &child,
                                                                   std::uint64_t chain_id,
                                                                   std::size_t max_transactions,
                                                                   ethereum_paris_detail::precompile_capacity capacity =
                                                                           {}) {
                const auto input =
                        authenticate_ethereum_l1_transfers(data, parent, child, chain_id, max_transactions, capacity);
                auto proof = ethereum_l1_proof_detail::prove_circuit<ethereum_profiled_transfers_builder>(
                    input, input.steps.size(), data.codes.has_value());
                if (proof.size() > max_ethereum_transfer_batch_proof_bytes)
                    throw std::length_error("Transfer batch proof exceeds verifier capacity");
                return proof;
            }

            inline bool verify_ethereum_l1_transfers(const ethereum_l1_transfers_data &data,
                                                     const ethereum_rlp::digest &parent,
                                                     const ethereum_rlp::digest &child, std::uint64_t chain_id,
                                                     std::size_t max_transactions, ethereum_rlp::view proof,
                                                     ethereum_paris_detail::precompile_capacity capacity = {}) {
                if (proof.empty() || proof.size() > max_ethereum_transfer_batch_proof_bytes)
                    return false;
                if (data.receipts.size() > max_transactions)
                    return false;
                try {
                    auto input = authenticate_ethereum_l1_transfers(data, parent, child, chain_id, max_transactions,
                                                                    capacity);
                    return ethereum_l1_proof_detail::verify_circuit<ethereum_profiled_transfers_builder,
                        max_ethereum_transfer_batch_proof_bytes>(
                        [&] { return std::move(input); }, proof, data.receipts.size(), data.codes.has_value());
                } catch (const std::length_error &) {
                    throw;
                } catch (const std::exception &) {
                    return false;
                }
            }

            inline constexpr std::array<std::uint8_t, 9> ethereum_empty_192_signature{
                'C', '3', 'P', 'A', 'R',
                'E', 'M', 'P', 2
            };

            inline ethereum_rlp::bytes prove_ethereum_l1_empty_192(const ethereum_l1_transfers_data &data,
                                                                   const ethereum_rlp::digest &parent,
                                                                   const ethereum_rlp::digest &child,
                                                                   std::uint64_t chain_id,
                                                                   std::size_t max_transactions,
                                                                   ethereum_paris_detail::precompile_capacity capacity =
                                                                           {}) {
                if (!data.receipts.empty())
                    throw std::invalid_argument("The 192-query ordinary fallback requires an empty Paris block");
                auto input = authenticate_ethereum_l1_transfers(data, parent, child, chain_id, max_transactions,
                                                                capacity);
                auto proof =
                        ethereum_l1_proof_detail::prove_circuit<ethereum_transfers_builder,
                            ethereum_transfer_dfri_detail::scheme,
                            ethereum_settlement_queries::experimental>(input, std::size_t(0));
                if (proof.size() > max_ethereum_transfer_batch_proof_bytes - ethereum_empty_192_signature.size())
                    throw std::length_error("Empty Paris proof exceeds verifier capacity");
                proof.insert(proof.begin(), ethereum_empty_192_signature.begin(), ethereum_empty_192_signature.end());
                return proof;
            }

            inline bool verify_ethereum_l1_empty_192(const ethereum_l1_transfers_data &data,
                                                     const ethereum_rlp::digest &parent,
                                                     const ethereum_rlp::digest &child, std::uint64_t chain_id,
                                                     std::size_t max_transactions, ethereum_rlp::view file,
                                                     ethereum_paris_detail::precompile_capacity capacity = {}) {
                if (!data.receipts.empty() || file.size() <= ethereum_empty_192_signature.size() ||
                    file.size() > max_ethereum_transfer_batch_proof_bytes ||
                    !std::ranges::equal(file.first(ethereum_empty_192_signature.size()), ethereum_empty_192_signature))
                    return false;
                return ethereum_l1_proof_detail::verify_circuit<
                    ethereum_transfers_builder, max_ethereum_transfer_batch_proof_bytes,
                    ethereum_transfer_dfri_detail::scheme,
                    ethereum_settlement_queries::experimental>(
                    [&] {
                        return authenticate_ethereum_l1_transfers(data, parent, child, chain_id, max_transactions,
                                                                  capacity);
                    },
                    file.subspan(ethereum_empty_192_signature.size()), std::size_t(0));
            }
        }
    }
} // namespace nil::blueprint::bbf
