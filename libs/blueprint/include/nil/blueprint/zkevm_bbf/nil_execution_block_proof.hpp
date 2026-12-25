#pragma once

#include <algorithm>
#include <array>
#include <charconv>
#include <istream>
#include <sstream>
#include <string_view>
#include <nil/blueprint/zkevm_bbf/types/nil_byte_policy.hpp>
#include <nil/blueprint/zkevm_bbf/ethereum_l1_proof.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/nil_execution_block.hpp>

namespace nil {
    namespace blueprint {
        namespace bbf {
            namespace nil_execution_proof {
                using shape = zkevm_big_field::nil_execution_block_shape;
                using field = nil_byte_policy::field_type;
                using circuit = zkevm_big_field::nil_execution_block<field, GenerationStage::assignment>;
                // A portable proof requires the same selector and constraint ordering in
                // independently launched prover and verifier processes.
                template<typename Field, GenerationStage Stage>
                class portable_circuit : public zkevm_big_field::nil_execution_block<Field, Stage> {
                    using base = zkevm_big_field::nil_execution_block<Field, Stage>;

                public:
                    using base::base;
                    static constexpr bool reproducible_setup = true;
                };

                using builder = circuit_builder<field, portable_circuit, shape>;
                using bytes = std::vector<std::uint8_t>;
                constexpr std::size_t max_records = 16, max_rows = 32768, max_forwarded_bytes = 4096;
                constexpr std::size_t max_proof_bytes = 16 * 1024 * 1024;
                constexpr std::size_t max_proof_192_bytes = 48 * 1024 * 1024;
                constexpr std::array<std::uint8_t, 10> proof_192_tag{'C', '3', 'N', 'I', 'L', 'B', 'L', 'K', 1, 192};
                constexpr std::string_view version = "nil-d67cbbe-refund-layout-v1";

                struct candidate_domains {
                    static constexpr std::string_view lpc_openings_domain = "crypto3/nil-refund-192/lpc-openings/v1";
                    static constexpr std::string_view fri_final_polynomial_domain =
                            "crypto3/nil-refund-192/fri-final/v1";
                    static constexpr std::string_view fri_query_domain = "crypto3/nil-refund-192/fri-query/v1";
                };

                struct candidate_lpc : ethereum_l1_proof_detail::lpc {
                    struct fri_type : ethereum_l1_proof_detail::lpc::fri_type {
                        using transcript_domains = candidate_domains;
                    };
                };

                using candidate_scheme = ethereum_l1_proof_detail::commitments::lpc_commitment_scheme<candidate_lpc>;

                inline bool has_192_tag(std::span<const std::uint8_t> proof) {
                    return proof.size() >= proof_192_tag.size() &&
                           std::ranges::equal(proof.first(proof_192_tag.size()), proof_192_tag);
                }

                inline std::uint64_t unsigned_number(std::string_view text, std::uint64_t maximum) {
                    std::uint64_t value{};
                    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
                    if (error != std::errc{} || end != text.data() + text.size() || value > maximum)
                        throw std::invalid_argument("Invalid unsigned Nil profile value");
                    return value;
                }

                inline void check_proposal(const nil_execution_proposal &proposal) {
                    if (proposal.inbound.size() > max_records || proposal.forwarded.size() > max_records ||
                        proposal.shard_hashes.size() > 4096)
                        throw std::invalid_argument(
                            "Nil proposal exceeds the proof runner's transaction or shard capacity");
                    for (const auto &tx: proposal.forwarded)
                        if (tx.size() > max_forwarded_bytes)
                            throw std::invalid_argument("Forwarded transaction exceeds proof capacity");
                }

                inline void check_capacity(const shape &s) {
                    if (s.refund_accounts.size() > max_records || s.forwarded.size() > max_records)
                        throw std::invalid_argument("Nil execution layout exceeds the configured record count");
                    for (const auto &tx: s.forwarded)
                        if (tx.size() > max_forwarded_bytes)
                            throw std::invalid_argument("Forwarded transaction exceeds proof capacity");
                    if (circuit::get_minimal_requirements(s).rows >= max_rows)
                        throw std::invalid_argument("Nil execution layout exceeds the configured proving rows");
                }

                // Prover and verifier can exchange the trie topology separately from the
                // witness. The verifier selects this layout and supplies its own proposal,
                // shard and gas scale. No account data or sibling hashes occur here.
                inline std::string encode_layout(const shape &s) {
                    check_capacity(s);
                    std::ostringstream out;
                    out << version << '\n' << s.headers.parent_outbound_count << ' ' << s.refund_accounts.size() <<
                            '\n';
                    auto path = [&](const nil_state_path &p) {
                        out << p.nodes.size();
                        for (const auto &n: p.nodes)
                            out << ' ' << static_cast<unsigned>(n.type) << ' ' << n.nibbles << ' ' << n.children << ' '
                                    << n.slot;
                        out << '\n';
                    };
                    for (std::size_t i = 0; i < s.refund_accounts.size(); ++i) {
                        out << s.created_refunds.contains(i) << ' ' << s.surviving_accounts.contains(i) << '\n';
                        path(s.refund_accounts[i]);
                        if (const auto *survivor = s.surviving_account(i))
                            path(*survivor);
                    }
                    return out.str();
                }

                inline shape read_layout(std::istream &in, const nil_execution_proposal &proposal,
                                         std::uint32_t shard_id,
                                         double gas_scale) {
                    check_proposal(proposal);
                    std::string token;
                    if (!(in >> token) || token != version)
                        throw std::invalid_argument("Unrecognized Nil circuit layout");
                    auto number = [&](std::uint64_t maximum) {
                        if (!(in >> token))
                            throw std::invalid_argument("Truncated Nil circuit layout");
                        return unsigned_number(token, maximum);
                    };
                    shape result{};
                    result.headers = {shard_id, number(UINT64_MAX), gas_scale};
                    const auto count = number(max_records);
                    if (count != proposal.inbound.size())
                        throw std::invalid_argument("Nil layout and proposal refund counts differ");
                    for (const auto &tx: proposal.forwarded)
                        result.forwarded.push_back(nil_transaction_shape::parse(tx));
                    auto path = [&] {
                        nil_state_path p;
                        const auto nodes = number(65);
                        for (std::size_t i = 0; i < nodes; ++i) {
                            const auto kind = static_cast<nil_state_path::kind>(number(2));
                            const auto nibbles = number(64);
                            const auto children = static_cast<std::uint16_t>(number(UINT16_MAX));
                            const auto slot = static_cast<unsigned>(number(15));
                            if ((kind == nil_state_path::kind::branch && nibbles != 0) ||
                                (kind != nil_state_path::kind::branch && (children != 0 || slot != 0)))
                                throw std::invalid_argument("Noncanonical Nil path parameters");
                            p.nodes.push_back({kind, std::size_t(nibbles), children, slot});
                        }
                        p.validate(nil_smart_contract_layout::encoded_size);
                        return p;
                    };
                    for (std::size_t i = 0; i < count; ++i) {
                        if (number(1))
                            result.created_refunds.insert(i);
                        const bool surviving = number(1) != 0;
                        result.refund_accounts.push_back(path());
                        if (surviving)
                            result.surviving_accounts.emplace(i, path());
                    }
                    if (in >> token)
                        throw std::invalid_argument("Unexpected bytes after the Nil layout");
                    check_capacity(result);
                    return result;
                }

                struct public_column {
                    std::vector<field::value_type> values;

                    template<typename Visitor>
                    void visit(Visitor &&f) const {
                        for (const auto &v: values)
                            f(v);
                    }
                };

                inline auto witness_inputs(const nil_execution_block_data &data, const nil_execution_proposal &proposal,
                                           std::span<const std::uint8_t, 32> parent,
                                           std::span<const std::uint8_t, 32> child,
                                           const shape &trusted_shape) {
                    check_proposal(proposal);
                    auto [actual, input] = prepare_nil_execution_block(
                        data, proposal, parent, child, trusted_shape.headers.shard_id,
                        trusted_shape.headers.gas_price_scale);
                    if (encode_layout(actual) != encode_layout(trusted_shape) ||
                        trusted_shape.forwarded.size() != actual.forwarded.size())
                        throw std::invalid_argument("Witness does not match the verifier's Nil circuit layout");
                    nil_execution_block_public_inputs<field>(trusted_shape, parent, child, proposal);
                    return input;
                }

                inline public_column public_inputs(const nil_execution_proposal &proposal,
                                                   std::span<const std::uint8_t, 32> parent,
                                                   std::span<const std::uint8_t, 32> child,
                                                   const shape &trusted_shape) {
                    check_proposal(proposal);
                    check_capacity(trusted_shape);
                    auto columns = nil_execution_block_public_inputs<field>(trusted_shape, parent, child, proposal);
                    return public_column{std::move(columns.front())};
                }
            } // namespace nil_execution_proof

            inline std::vector<std::uint8_t> prove_nil_execution_block(const nil_execution_block_data &data,
                                                                       const nil_execution_proposal &proposal,
                                                                       std::span<const std::uint8_t, 32>
                                                                       parent,
                                                                       std::span<const std::uint8_t, 32>
                                                                       child,
                                                                       const nil_execution_proof::shape &
                                                                       trusted_shape) {
                using namespace nil_execution_proof;
                auto proof = ethereum_l1_proof_detail::prove_circuit<builder>(
                    witness_inputs(data, proposal, parent, child, trusted_shape), trusted_shape);
                if (proof.size() > max_proof_bytes)
                    throw std::invalid_argument("Nil proof exceeds its wire capacity");
                return proof;
            }

            inline bool verify_nil_execution_block(const nil_execution_proposal &proposal,
                                                   std::span<const std::uint8_t, 32>
                                                   parent,
                                                   std::span<const std::uint8_t, 32>
                                                   child,
                                                   const nil_execution_proof::shape &trusted_shape,
                                                   std::span<const std::uint8_t>
                                                   proof) {
                using namespace nil_execution_proof;
                if (has_192_tag(proof))
                    return false;
                return ethereum_l1_proof_detail::verify_circuit<builder, max_proof_bytes>(
                    [&] { return public_inputs(proposal, parent, child, trusted_shape); }, proof, trusted_shape);
            }

            inline std::vector<std::uint8_t> prove_nil_execution_block_192(const nil_execution_block_data &data,
                                                                           const nil_execution_proposal &proposal,
                                                                           std::span<const std::uint8_t, 32>
                                                                           parent,
                                                                           std::span<const std::uint8_t, 32>
                                                                           child,
                                                                           const nil_execution_proof::shape &
                                                                           trusted_shape) {
                using namespace nil_execution_proof;
                auto proof = ethereum_l1_proof_detail::prove_circuit<builder, candidate_scheme,
                    ethereum_settlement_queries::experimental>(
                    witness_inputs(data, proposal, parent, child, trusted_shape), trusted_shape);
                if (proof.size() > max_proof_192_bytes - proof_192_tag.size())
                    throw std::invalid_argument("Nil 192-query proof exceeds its wire capacity");
                proof.insert(proof.begin(), proof_192_tag.begin(), proof_192_tag.end());
                return proof;
            }

            inline bool verify_nil_execution_block_192(const nil_execution_proposal &proposal,
                                                       std::span<const std::uint8_t, 32>
                                                       parent,
                                                       std::span<const std::uint8_t, 32>
                                                       child,
                                                       const nil_execution_proof::shape &trusted_shape,
                                                       std::span<const std::uint8_t>
                                                       proof) {
                using namespace nil_execution_proof;
                if (proof.size() > max_proof_192_bytes || !has_192_tag(proof))
                    return false;
                return ethereum_l1_proof_detail::verify_circuit<builder, max_proof_192_bytes - proof_192_tag.size(),
                    candidate_scheme, ethereum_settlement_queries::experimental>(
                    [&] { return public_inputs(proposal, parent, child, trusted_shape); },
                    proof.subspan(proof_192_tag.size()),
                    trusted_shape);
            }
        }
    }
} // namespace nil::blueprint::bbf
