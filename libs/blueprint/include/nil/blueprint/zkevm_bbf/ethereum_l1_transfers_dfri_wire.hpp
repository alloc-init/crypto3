#pragma once

#include <algorithm>
#include <array>
#include <bit>
#include <cstdint>
#include <limits>
#include <numeric>
#include <span>

#include <nil/blueprint/zkevm_bbf/ethereum_l1_transfers_dfri.hpp>

namespace nil {
    namespace blueprint {
        namespace bbf {
            inline constexpr std::size_t max_ethereum_transfer_dfri_bytes = 32 * 1024 * 1024;

            inline constexpr std::size_t max_ethereum_transfer_dfri_192_bytes = 3 * max_ethereum_transfer_dfri_bytes;

            namespace ethereum_transfer_dfri_wire {
                namespace protocol = ethereum_transfer_dfri_detail;
                using protocol::aggregate;
                using protocol::field;
                using protocol::value;
                using hash = protocol::native::hash::digest_type;
                using merkle = protocol::lpc::fri_type::merkle_proof_type;
                using ethereum_rlp::bytes;
                using ethereum_rlp::view;

                // Version 1 is the Paris BN254 settlement relation, binary Keccak LPC,
                // 64 queries, unit FRI steps, and the domain-separated dFRI transcript.
                constexpr std::array<std::uint8_t, 9> signature{'C', '3', 'P', 'A', 'R', 'D', 'F', 'R', 1};
                constexpr std::array<std::uint8_t, 9> signature_192{'C', '3', 'P', 'A', 'R', 'D', 'F', 'R', 2};
                constexpr std::array<std::uint8_t, 9> public_code_signature{'C', '3', 'P', 'A', 'R', 'D', 'F', 'R', 3};
                constexpr std::array<std::uint8_t, 9> public_code_signature_192{
                    'C', '3', 'P', 'A', 'R', 'D', 'F', 'R', 4
                };

                inline const auto &wire_signature(ethereum_settlement_queries profile, bool public_code = false) {
                    switch (profile) {
                        case ethereum_settlement_queries::standard:
                            return public_code ? public_code_signature : signature;
                        case ethereum_settlement_queries::experimental:
                            return public_code ? public_code_signature_192 : signature_192;
                    }
                    throw std::invalid_argument("Unsupported Paris dFRI file version");
                }

                constexpr std::size_t header_size = signature.size() + 2 + 2 * 32;

                struct geometry {
                    std::vector<std::vector<std::size_t>> layout;
                    hash fixed_root;
                    std::size_t leaves, height, rounds, queries, final_limit;

                    std::size_t file_size(std::size_t count, std::size_t final_count) const {
                        if (!count || count > protocol::max_steps || !final_count || final_count > final_limit)
                            throw std::invalid_argument("Invalid Paris dFRI proof dimensions");
                        std::size_t openings = 0, polynomials = 0;
                        for (const auto &batch: layout) {
                            openings += std::accumulate(batch.begin(), batch.end(), std::size_t(0));
                            polynomials += batch.size();
                        }
                        std::size_t round_words = 0;
                        for (std::size_t i = 0; i < rounds; ++i)
                            round_words += 2 + height - i;
                        const auto initial_words = 2 * polynomials + layout.size() * height;
                        const auto child_words = layout.size() - 1 + openings + queries * initial_words;
                        const auto size = header_size + 4 * queries +
                                          32 * (rounds + final_count + queries * round_words + count * child_words);
                        const auto limit =
                                queries == 192 ?
                                    max_ethereum_transfer_dfri_192_bytes :
                                    max_ethereum_transfer_dfri_bytes;
                        if (size > limit)
                            throw std::length_error("Paris dFRI proof exceeds file limit");
                        return size;
                    }
                };

                template<ethereum_settlement_queries Profile, bool PublicCode = false>
                inline const geometry &profile_geometry() {
                    static const auto result = [] {
                        protocol::profiled_builder b(PublicCode);
                        auto table = b.get_presets();
                        auto d = table.get_description();
                        d.usable_rows_amount = table.rows_amount();
                        d.rows_amount = protocol::native::snark::basic_padding(table);
                        auto fri = protocol::native::fri(d.rows_amount, Profile);
                        protocol::scheme pcs(fri);
                        const auto &cs = b.get_circuit();
                        auto key = protocol::preprocessor::process(cs, table.public_table(), d, pcs, 10).common_data;
                        auto layout = ethereum_l1_opening_layout(*key, cs);
                        const auto leaves = fri.D.front()->size() / 2;
                        const std::size_t height = std::bit_width(leaves) - 1;
                        const auto final_limit = 1 + (fri.max_degree >> fri.r);
                        if (layout.empty() || !std::has_single_bit(leaves) ||
                            leaves > std::numeric_limits<std::uint32_t>::max() || !fri.r || fri.r != fri.step_list.
                            size() ||
                            fri.r > height + 1 || fri.lambda != static_cast<std::size_t>(Profile) || fri.use_grinding ||
                            final_limit > 255 || !std::ranges::all_of(fri.step_list, [](auto s) { return s == 1; }))
                            throw std::logic_error("Unexpected trusted Paris dFRI protocol shape");
                        return geometry{
                            std::move(layout), key->commitments.fixed_values, leaves, height, fri.r, fri.lambda,
                            final_limit
                        };
                    }();
                    return result;
                }

                inline const geometry &
                trusted_geometry(ethereum_settlement_queries profile = ethereum_settlement_queries::standard,
                                 bool public_code = false) {
                    switch (profile) {
                        case ethereum_settlement_queries::standard:
                            return public_code ?
                                       profile_geometry<ethereum_settlement_queries::standard, true>() :
                                       profile_geometry<ethereum_settlement_queries::standard, false>();
                        case ethereum_settlement_queries::experimental:
                            return public_code ?
                                       profile_geometry<ethereum_settlement_queries::experimental, true>() :
                                       profile_geometry<ethereum_settlement_queries::experimental, false>();
                    }
                    throw std::invalid_argument("Unsupported Paris dFRI configuration");
                }

                // Roots and sibling orientations are implied by the circuit commitments,
                // shared query index and round. The file carries only sibling digests.
                struct writer {
                    static constexpr bool reading = false;
                    bytes out;

                    void digest(const auto &h) {
                        out.insert(out.end(), h.begin(), h.end());
                    }

                    void scalar(const value &v) {
                        std::array<std::uint8_t, 32> data{};
                        auto n = v.to_integral();
                        boost::multiprecision::export_bits(n, data.rbegin(), 8, false);
                        digest(data);
                    }

                    void index(std::uint32_t n) {
                        for (unsigned shift: {24, 16, 8, 0})
                            out.push_back(static_cast<std::uint8_t>(n >> shift));
                    }

                    void path(const merkle &proof, const hash &root, std::size_t leaf, std::size_t height) {
                        if (proof.root() != root || proof.leaf_index() != leaf || proof.path().size() != height)
                            throw std::invalid_argument("Inconsistent Paris dFRI Merkle opening");
                        for (const auto &layer: proof.path()) {
                            if (layer[0].position() != ((leaf & 1u) ^ 1u))
                                throw std::invalid_argument("Invalid binary Merkle orientation");
                            digest(layer[0].hash());
                            leaf >>= 1;
                        }
                    }
                };

                struct reader {
                    static constexpr bool reading = true;
                    view remaining;

                    view take(std::size_t n) {
                        if (remaining.size() < n)
                            throw std::invalid_argument("Truncated Paris dFRI proof");
                        const auto first = remaining.first(n);
                        remaining = remaining.subspan(n);
                        return first;
                    }

                    void digest(auto &h) {
                        const auto data = take(h.size());
                        std::copy(data.begin(), data.end(), h.begin());
                    }

                    void scalar(value &v) {
                        const auto data = take(32);
                        // Import all 256 wire bits before converting to the 254-bit field type.
                        zkevm_word_type n;
                        boost::multiprecision::import_bits(n, data.begin(), data.end(), 8, true);
                        if (n >= field::modulus)
                            throw std::invalid_argument("Noncanonical BN254 scalar in Paris dFRI proof");
                        v = value(static_cast<field::integral_type>(n));
                    }

                    void index(std::uint32_t &n) {
                        n = 0;
                        for (auto byte: take(4))
                            n = (n << 8) | byte;
                    }

                    void path(merkle &proof, const hash &root, std::size_t leaf, std::size_t height) {
                        merkle::path_type layers(height);
                        auto index = leaf;
                        for (auto &layer: layers) {
                            hash sibling;
                            digest(sibling);
                            layer[0] = merkle::path_element_type(sibling, (index & 1u) ^ 1u);
                            index >>= 1;
                        }
                        proof = merkle(leaf, root, std::move(layers));
                    }
                };

                template<typename Codec, typename Container>
                void extent(Container &v, std::size_t n) {
                    if constexpr (Codec::reading)
                        v.resize(n);
                    else if (v.size() != n)
                        throw std::invalid_argument("Paris dFRI object differs from circuit shape");
                }

                // Walk the same trusted layout on both paths. Only the authenticated
                // transaction count and a bounded final coefficient count vary per file.
                template<typename Codec, typename Proof>
                void payload(Codec &io, Proof &proof, const geometry &shape, std::size_t count,
                             std::size_t final_count) {
                    auto &parts = proof.aggregated_proof;
                    auto &commitments = parts.fri_proof.fri_commitments_proof_part;
                    auto &rounds = parts.fri_proof.fri_round_proof.round_proofs;
                    extent<Codec>(proof.partial_proofs, count);
                    extent<Codec>(parts.initial_proofs_per_prover, count);
                    extent<Codec>(commitments.fri_roots, shape.rounds);
                    extent<Codec>(commitments.final_polynomial, final_count);
                    extent<Codec>(rounds, shape.queries);
                    if constexpr (Codec::reading)
                        parts.proof_of_work = 0;
                    else if (parts.proof_of_work != 0)
                        throw std::invalid_argument("Unexpected Paris dFRI grinding nonce");
                    for (auto &h: commitments.fri_roots)
                        io.digest(h);
                    for (auto &coefficient: commitments.final_polynomial)
                        io.scalar(coefficient);
                    for (std::size_t i = 0; i < count; ++i) {
                        auto &roots = proof.partial_proofs[i].commitments;
                        auto &initial = parts.initial_proofs_per_prover[i];
                        auto &z = initial.z;
                        if constexpr (!Codec::reading) {
                            if (roots.size() + 1 != shape.layout.size() || z.get_batches_num() != shape.layout.size())
                                throw std::invalid_argument("Wrong number of Paris dFRI commitment batches");
                        }
                        for (std::size_t b = 0; b < shape.layout.size(); ++b) {
                            if (b) {
                                if constexpr (Codec::reading)
                                    roots.try_emplace(b);
                                io.digest(roots.at(b));
                            }
                            const auto &layout = shape.layout[b];
                            if constexpr (Codec::reading)
                                z.set_batch_size(b, layout.size());
                            else if (z.get_batch_size(b) != layout.size())
                                throw std::invalid_argument("Wrong Paris dFRI polynomial count");
                            for (std::size_t p = 0; p < layout.size(); ++p) {
                                if constexpr (Codec::reading)
                                    z.set_poly_points_number(b, p, layout[p]);
                                else if (z.get_poly_points_number(b, p) != layout[p])
                                    throw std::invalid_argument("Wrong Paris dFRI evaluation count");
                                for (std::size_t j = 0; j < layout[p]; ++j) {
                                    if constexpr (Codec::reading) {
                                        value v;
                                        io.scalar(v);
                                        z.set(b, p, j, v);
                                    } else
                                        io.scalar(z.get(b, p, j));
                                }
                            }
                        }
                        extent<Codec>(initial.initial_fri_proofs.initial_proofs, shape.queries);
                    }
                    for (std::size_t q = 0; q < shape.queries; ++q) {
                        std::uint32_t leaf{};
                        if constexpr (!Codec::reading) {
                            const auto first =
                                    parts.initial_proofs_per_prover[0].initial_fri_proofs.initial_proofs[q].at(0).p.
                                    leaf_index();
                            if (first >= shape.leaves)
                                throw std::invalid_argument("Invalid dFRI leaf index");
                            leaf = static_cast<std::uint32_t>(first);
                        }
                        io.index(leaf);
                        if (leaf >= shape.leaves)
                            throw std::invalid_argument("Invalid dFRI leaf index");
                        for (std::size_t i = 0; i < count; ++i) {
                            auto &query = parts.initial_proofs_per_prover[i].initial_fri_proofs.initial_proofs[q];
                            if constexpr (!Codec::reading) {
                                if (query.size() != shape.layout.size())
                                    throw std::invalid_argument("Wrong Paris dFRI query batch count");
                            }
                            for (std::size_t b = 0; b < shape.layout.size(); ++b) {
                                if constexpr (Codec::reading)
                                    query.try_emplace(b);
                                auto &opening = query.at(b);
                                extent<Codec>(opening.values, shape.layout[b].size());
                                for (auto &values: opening.values) {
                                    extent<Codec>(values, 1);
                                    for (auto &v: values[0])
                                        io.scalar(v);
                                }
                                const auto &root = b ? proof.partial_proofs[i].commitments.at(b) : shape.fixed_root;
                                io.path(opening.p, root, leaf, shape.height);
                            }
                        }
                        extent<Codec>(rounds[q], shape.rounds);
                        for (std::size_t r = 0; r < shape.rounds; ++r) {
                            auto &round = rounds[q][r];
                            extent<Codec>(round.y, 1);
                            for (auto &v: round.y[0])
                                io.scalar(v);
                            io.path(round.p, commitments.fri_roots[r], leaf % (shape.leaves >> r), shape.height - r);
                        }
                    }
                }

                inline bytes encode(const aggregate &proof, const ethereum_rlp::digest &parent,
                                    const ethereum_rlp::digest &child,
                                    ethereum_settlement_queries profile = ethereum_settlement_queries::standard,
                                    bool public_code = false) {
                    const auto &shape = trusted_geometry(profile, public_code);
                    const auto count = proof.partial_proofs.size();
                    const auto final_count =
                            proof.aggregated_proof.fri_proof.fri_commitments_proof_part.final_polynomial.size();
                    const auto length = shape.file_size(count, final_count);
                    writer w;
                    w.out.reserve(length);
                    w.digest(wire_signature(profile, public_code));
                    w.out.push_back(static_cast<std::uint8_t>(count));
                    w.out.push_back(static_cast<std::uint8_t>(final_count));
                    w.digest(parent);
                    w.digest(child);
                    payload(w, proof, shape, count, final_count);
                    if (w.out.size() != length)
                        throw std::logic_error("Paris dFRI encoding size differs from setup");
                    return std::move(w.out);
                }

                inline aggregate decode(view file, std::size_t count, const ethereum_rlp::digest &parent,
                                        const ethereum_rlp::digest &child,
                                        ethereum_settlement_queries profile = ethereum_settlement_queries::standard,
                                        bool public_code = false) {
                    const auto limit = profile == ethereum_settlement_queries::experimental ?
                                           max_ethereum_transfer_dfri_192_bytes :
                                           max_ethereum_transfer_dfri_bytes;
                    if (file.size() > limit)
                        throw std::length_error("Oversized Paris dFRI proof");
                    reader r{file};
                    if (!std::ranges::equal(r.take(signature.size()), wire_signature(profile, public_code)) ||
                        r.take(1)[0] != count)
                        throw std::invalid_argument("Unexpected Paris dFRI proof version or settlement count");
                    const auto final_count = r.take(1)[0];
                    if (!std::ranges::equal(r.take(32), parent) || !std::ranges::equal(r.take(32), child))
                        throw std::invalid_argument("Paris dFRI proof names different block identities");
                    const auto &shape = trusted_geometry(profile, public_code);
                    if (file.size() != shape.file_size(count, final_count))
                        throw std::invalid_argument("Incorrect Paris dFRI file length");
                    aggregate result;
                    payload(r, result, shape, count, final_count);
                    if (!r.remaining.empty())
                        throw std::invalid_argument("Trailing Paris dFRI proof data");
                    return result;
                }
            } // namespace ethereum_transfer_dfri_wire

            inline ethereum_rlp::bytes prove_ethereum_l1_transfers_dfri_file(
                const ethereum_l1_transfers_data &data, const ethereum_rlp::digest &parent,
                const ethereum_rlp::digest &child,
                std::uint64_t chain_id, std::size_t capacity,
                ethereum_paris_detail::precompile_capacity precompiles = {}) {
                return ethereum_transfer_dfri_wire::encode(
                    prove_ethereum_l1_transfers_dfri(data, parent, child, chain_id, capacity, precompiles), parent,
                    child,
                    ethereum_settlement_queries::standard, data.codes.has_value());
            }

            inline bool verify_ethereum_l1_transfers_dfri_file(const ethereum_l1_transfers_data &data,
                                                               const ethereum_rlp::digest &parent,
                                                               const ethereum_rlp::digest &child,
                                                               std::uint64_t chain_id,
                                                               std::size_t capacity, ethereum_rlp::view file,
                                                               ethereum_paris_detail::precompile_capacity precompiles =
                                                                       {}) {
                const auto count = data.receipts.size();
                if (!count || count > std::min(capacity, ethereum_transfer_dfri_detail::max_steps))
                    return false;
                try {
                    auto proof = ethereum_transfer_dfri_wire::decode(
                        file, count, parent, child, ethereum_settlement_queries::standard, data.codes.has_value());
                    return verify_ethereum_l1_transfers_dfri(data, parent, child, chain_id, capacity, proof,
                                                             precompiles);
                } catch (const std::exception &) {
                    return false;
                }
            }

            inline ethereum_rlp::bytes prove_ethereum_l1_transfers_dfri_192_file(
                const ethereum_l1_transfers_data &data, const ethereum_rlp::digest &parent,
                const ethereum_rlp::digest &child,
                std::uint64_t chain_id, std::size_t capacity,
                ethereum_paris_detail::precompile_capacity precompiles = {}) {
                constexpr auto profile = ethereum_settlement_queries::experimental;
                const auto proof = prove_ethereum_l1_transfers_dfri_with_queries(
                    data, parent, child, chain_id, capacity,
                    precompiles, profile);
                return ethereum_transfer_dfri_wire::encode(proof, parent, child, profile, data.codes.has_value());
            }

            inline bool verify_ethereum_l1_transfers_dfri_192_file(
                const ethereum_l1_transfers_data &data, const ethereum_rlp::digest &parent,
                const ethereum_rlp::digest &child,
                std::uint64_t chain_id, std::size_t capacity, ethereum_rlp::view file,
                ethereum_paris_detail::precompile_capacity precompiles = {}) {
                const auto count = data.receipts.size();
                if (!count || count > std::min(capacity, ethereum_transfer_dfri_detail::max_steps))
                    return false;
                constexpr auto profile = ethereum_settlement_queries::experimental;
                try {
                    auto proof =
                            ethereum_transfer_dfri_wire::decode(file, count, parent, child, profile,
                                                                data.codes.has_value());
                    return verify_ethereum_l1_transfers_dfri_with_queries(
                        data, parent, child, chain_id, capacity, proof,
                        precompiles, profile);
                } catch (const std::exception &) {
                    return false;
                }
            }
        }
    }
} // namespace nil::blueprint::bbf
