#pragma once

#include <bit>
#include <utility>
#include <nil/blueprint/bbf/circuit_builder.hpp>
#include <nil/blueprint/zkevm_bbf/ethereum_l1_proof_shape.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/ethereum_l1_block.hpp>
#include <nil/crypto3/marshalling/zk/types/commitments/lpc.hpp>
#include <nil/crypto3/marshalling/zk/types/placeholder/proof.hpp>
#include <nil/crypto3/zk/snark/systems/plonk/placeholder/preprocessor.hpp>
#include <nil/crypto3/zk/snark/systems/plonk/placeholder/prover.hpp>
#include <nil/crypto3/zk/snark/systems/plonk/placeholder/verifier.hpp>

namespace nil {
    namespace blueprint {
        namespace bbf {
            enum class ethereum_settlement_queries : std::size_t { standard = 64, experimental = 192 };

            namespace ethereum_l1_proof_detail {
                namespace snark = nil::crypto3::zk::snark;
                namespace commitments = nil::crypto3::zk::commitments;
                using field = ethereum_l1_field;
                using builder = circuit_builder<field, zkevm_big_field::ethereum_l1_transfer>;
                using call_builder = circuit_builder<field, zkevm_big_field::ethereum_l1_call_settlement>;
                using hash = nil::crypto3::hashes::keccak_1600<256>;
                using lpc =
                commitments::list_polynomial_commitment<field,
                    commitments::list_polynomial_commitment_params<hash, hash, 2>>;
                using scheme = commitments::lpc_commitment_scheme<lpc>;
                using params = snark::placeholder_params<snark::placeholder_circuit_params<field>, scheme>;
                using preprocessor = snark::placeholder_public_preprocessor<field, params>;
                using proof = snark::placeholder_proof<field, params>;
                using endian = nil::marshalling::option::big_endian;
                namespace wire = nil::crypto3::marshalling::types;
                using encoded_proof = wire::placeholder_proof<nil::marshalling::field_type<endian>, proof>;
                // The fixed 512-row circuit with 64 FRI queries serializes to under 1 MiB.
                inline constexpr std::size_t max_proof_bytes = 1024 * 1024;

                inline auto fri(std::size_t padded_rows,
                                ethereum_settlement_queries queries = ethereum_settlement_queries::standard) {
                    if (queries != ethereum_settlement_queries::standard &&
                        queries != ethereum_settlement_queries::experimental)
                        throw std::invalid_argument("Unknown BN254 settlement FRI profile");
                    // Fixed on both paths. A proof never selects its verifier parameters.
                    return lpc::fri_type::params_type(1, std::bit_width(padded_rows) - 1,
                                                      static_cast<std::size_t>(queries), 2,
                                                      false, 0);
                }

                template<typename Scheme>
                struct bn254_backend {
                    using parameters = snark::placeholder_params<snark::placeholder_circuit_params<field>, Scheme>;
                    using public_preprocessor = snark::placeholder_public_preprocessor<field, parameters>;
                    using proof_type = snark::placeholder_proof<field, parameters>;
                    using encoded = wire::placeholder_proof<nil::marshalling::field_type<endian>, proof_type>;
                };

                template<typename Builder, typename Scheme = scheme,
                         ethereum_settlement_queries Queries = ethereum_settlement_queries::standard, typename Input,
                         typename... Args>
                inline ethereum_rlp::bytes prove_circuit(const Input &input, Args &&... args) {
                    using backend = bn254_backend<Scheme>;
                    Builder b{std::forward<Args>(args)...};
                    auto [assignment, component, desc] = b.assign(input);
                    if (!b.is_satisfied(assignment))
                        throw std::invalid_argument("Block circuit constraints are unsatisfied");
                    const auto protocol = fri(desc.rows_amount, Queries);
                    Scheme pcs(protocol);
                    const auto &cs = b.get_circuit();
                    auto pub = backend::public_preprocessor::process(cs, assignment.public_table(), desc, pcs, 10);
                    // The native eval_storage wire encodes each batch width and opening
                    // count in one byte. Reject layouts that would be truncated by packing.
                    const auto layout = ethereum_l1_opening_layout(*pub.common_data, cs);
                    if (layout.empty() || std::ranges::any_of(layout, [](const auto &batch) {
                        return batch.size() > UINT8_MAX || std::ranges::any_of(batch, [](auto n) {
                            return n > UINT8_MAX;
                        });
                    }))
                        throw std::invalid_argument("Circuit opening dimensions exceed the BN254 proof encoding");
                    auto priv = snark::placeholder_private_preprocessor<field, typename backend::parameters>::process(
                        cs, assignment.private_table(), desc);
                    auto result = snark::placeholder_prover<field, typename backend::parameters>::process(
                        pub, std::move(priv),
                        desc, cs, pcs);
                    auto packed = wire::fill_placeholder_proof<endian, typename backend::proof_type>(result, protocol);
                    ethereum_rlp::bytes bytes(packed.length());
                    auto it = bytes.begin();
                    if (packed.write(it, bytes.size()) != nil::marshalling::status_type::success || it != bytes.end())
                        throw std::runtime_error("Unable to serialize block proof");
                    return bytes;
                }

                // Reconstruct the fixed circuit and verify against independently supplied
                // block hashes. Only the public data is needed to reconstruct the statement.
                template<typename Builder, std::size_t MaxProofBytes = max_proof_bytes, typename Scheme = scheme,
                         ethereum_settlement_queries Queries = ethereum_settlement_queries::standard, typename GetInput,
                         typename... Args>
                inline bool verify_circuit(GetInput get_input, ethereum_rlp::view proof_bytes, Args &&... args) {
                    try {
                        using backend = bn254_backend<Scheme>;
                        if (proof_bytes.empty() || proof_bytes.size() > MaxProofBytes)
                            return false;
                        auto input = get_input();
                        Builder b{std::forward<Args>(args)...};
                        auto at = b.get_presets();
                        std::vector<std::vector<field::value_type>> columns(1);
                        input.visit([&](const auto &v) {
                            at.public_input(0, columns.front().size()) = v;
                            columns.front().push_back(v);
                        });
                        auto desc = at.get_description();
                        desc.usable_rows_amount = at.rows_amount();
                        desc.rows_amount = snark::basic_padding(at);
                        typename backend::encoded packed;
                        auto it = proof_bytes.begin();
                        if (packed.read(it, proof_bytes.size()) != nil::marshalling::status_type::success ||
                            it != proof_bytes.end())
                            return false;
                        const auto protocol = fri(desc.rows_amount, Queries);
                        Scheme setup(protocol), verifier(protocol);
                        const auto &cs = b.get_circuit();
                        auto pub = backend::public_preprocessor::process(cs, at.public_table(), desc, setup, 10);
                        if (!valid_ethereum_l1_proof_shape(packed, *pub.common_data, cs, protocol))
                            return false;
                        auto p = wire::make_placeholder_proof<endian, typename backend::proof_type>(packed);
                        return snark::placeholder_verifier<field, typename backend::parameters>::process(
                            *pub.common_data, p, desc, cs, verifier, columns);
                    } catch (const std::exception &) {
                        return false;
                    }
                }
            } // namespace ethereum_l1_proof_detail

            inline ethereum_rlp::bytes prove_ethereum_l1_block(const ethereum_l1_block_data &data,
                                                               const ethereum_rlp::digest &parent,
                                                               const ethereum_rlp::digest &child,
                                                               std::uint64_t chain_id) {
                using namespace ethereum_l1_proof_detail;
                return prove_circuit<builder>(authenticate_ethereum_l1_block(data, parent, child, chain_id));
            }

            inline bool verify_ethereum_l1_block(const ethereum_l1_block_data &data, const ethereum_rlp::digest &parent,
                                                 const ethereum_rlp::digest &child, std::uint64_t chain_id,
                                                 ethereum_rlp::view proof_bytes) {
                using namespace ethereum_l1_proof_detail;
                return verify_circuit<builder>([&] {
                                                   return authenticate_ethereum_l1_block(data, parent, child, chain_id);
                                               },
                                               proof_bytes);
            }

            inline ethereum_rlp::bytes prove_ethereum_l1_call_settlement(const ethereum_l1_block_data &data,
                                                                         const ethereum_rlp::digest &parent,
                                                                         const ethereum_rlp::digest &child,
                                                                         std::uint64_t chain_id) {
                using namespace ethereum_l1_proof_detail;
                return prove_circuit<call_builder>(
                    authenticate_ethereum_l1_call_settlement(data, parent, child, chain_id));
            }

            inline bool verify_ethereum_l1_call_settlement(const ethereum_l1_block_data &data,
                                                           const ethereum_rlp::digest &parent,
                                                           const ethereum_rlp::digest &child, std::uint64_t chain_id,
                                                           ethereum_rlp::view proof_bytes) {
                using namespace ethereum_l1_proof_detail;
                return verify_circuit<call_builder>(
                    [&] { return authenticate_ethereum_l1_call_settlement(data, parent, child, chain_id); },
                    proof_bytes);
            }
        }
    }
} // namespace nil::blueprint::bbf
