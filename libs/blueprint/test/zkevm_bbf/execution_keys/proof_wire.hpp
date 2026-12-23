#pragma once

#include <algorithm>
#include <array>
#include <nil/blueprint/zkevm_bbf/types/zkevm_word.hpp>
#include <bit>
#include <cstdint>
#include <numeric>
#include <span>
#include <stdexcept>
#include <vector>

#include <nil/blueprint/zkevm_bbf/ethereum_l1_proof_shape.hpp>

namespace execution_proof_wire {
    using bytes = std::vector<std::uint8_t>;

    // Batch widths and opening counts come from the trusted circuit. In particular
    // the generic executor's witness batch exceeds the old LPC codec's one-byte count.
    template<bool Read>
    struct stream {
        bytes &data;
        std::size_t pos = 0;

        void octet(std::uint8_t &v) {
            if constexpr (Read) {
                if (pos == data.size())
                    throw std::invalid_argument("Truncated execution proof");
                v = data[pos++];
            } else
                data.push_back(v);
        }

        void number(std::uint32_t &n) {
            std::uint32_t word = 0;
            for (auto shift : {24, 16, 8, 0}) {
                auto v = static_cast<std::uint8_t>(n >> shift);
                octet(v);
                word = (word << 8) | v;
            }
            if constexpr (Read)
                n = word;
        }

        void digest(auto &h) {
            for (auto &v : h)
                octet(v);
        }

        void scalar(auto &v) {
            using F = typename std::remove_cvref_t<decltype(v)>::field_type;
            if constexpr (F::arity == 1) {
                std::array<std::uint8_t, 32> data {};
                if constexpr (!Read)
                    boost::multiprecision::export_bits(v.to_integral(), data.rbegin(), 8, false);
                digest(data);
                if constexpr (Read) {
                    nil::blueprint::zkevm_word_type n {};
                    boost::multiprecision::import_bits(n, data.begin(), data.end(), 8, true);
                    if (n >= F::modulus)
                        throw std::invalid_argument("Noncanonical BN254 proof scalar");
                    v = typename F::value_type(static_cast<typename F::integral_type>(n));
                }
            } else
                for (std::size_t i = 0; i < F::arity; ++i) {
                    auto &limb = v.coordinate(i);
                    std::uint32_t n = 0;
                    if constexpr (!Read)
                        n = static_cast<std::uint32_t>(limb.to_integral());
                    number(n);
                    if constexpr (Read) {
                        if (n >= 2013265921u)
                            throw std::invalid_argument("Noncanonical BabyBear proof coefficient");
                        limb = n;
                    }
                }
        }

        void extent(auto &values, std::size_t n) {
            if constexpr (Read)
                values.resize(n);
            else if (values.size() != n)
                throw std::invalid_argument("Execution proof differs from trusted geometry");
        }

        template<typename Path, typename Hash>
        void path(Path &p, const Hash &root, std::size_t leaf, std::size_t height) {
            if constexpr (Read) {
                typename Path::path_type layers(height);
                auto index = leaf;
                for (auto &layer : layers) {
                    Hash h;
                    digest(h);
                    layer[0] = typename Path::path_element_type(h, (index & 1u) ^ 1u);
                    index >>= 1;
                }
                p = Path(leaf, root, std::move(layers));
            } else {
                if (p.root() != root || p.leaf_index() != leaf || p.path().size() != height)
                    throw std::invalid_argument("Execution proof path differs from trusted geometry");
                for (const auto &layer : p.path()) {
                    if (layer[0].position() != ((leaf & 1u) ^ 1u))
                        throw std::invalid_argument("Invalid Merkle path");
                    auto h = layer[0].hash();
                    digest(h);
                    leaf >>= 1;
                }
            }
        }
    };

    template<bool Read, class Proof, class Common, class CS, class Protocol>
    void payload(bytes &data, Proof &proof, const Common &common, const CS &cs, const Protocol &protocol) {
        const auto layout = nil::blueprint::bbf::ethereum_l1_opening_layout(common, cs);
        const auto rounds = protocol.step_list.size(), leaves = protocol.D.front()->size() / 2;
        if (layout.size() != 5 || !rounds || !std::has_single_bit(leaves) || rounds > std::bit_width(leaves) ||
            !std::ranges::all_of(protocol.step_list, [](auto s) { return s == 1; }) || protocol.use_grinding)
            throw std::invalid_argument("Unsupported generic execution proof geometry");

        stream<Read> io {data};
        for (std::size_t batch = 1; batch < layout.size(); ++batch)
            io.digest(proof.commitments[batch]);
        auto &eval = proof.eval_proof.eval_proof;
        auto &fri = eval.fri_proof;
        if constexpr (Read)
            fri.proof_of_work = 0;
        else if (fri.proof_of_work != 0)
            throw std::invalid_argument("Unexpected grinding nonce");
        io.extent(fri.fri_roots, rounds);
        for (auto &root : fri.fri_roots)
            io.digest(root);
        std::uint32_t final_size = 0;
        if constexpr (!Read)
            final_size = fri.final_polynomial.size();
        io.number(final_size);
        if (!final_size || final_size > 1 + (protocol.max_degree >> rounds))
            throw std::invalid_argument("Invalid FRI final polynomial size");
        io.extent(fri.final_polynomial, final_size);
        for (auto &v : fri.final_polynomial)
            io.scalar(v);
        auto &z = eval.z;
        for (std::size_t b = 0; b < layout.size(); ++b) {
            const auto &batch = layout[b];
            if constexpr (Read)
                z.set_batch_size(b, batch.size());
            else if (z.get_batch_size(b) != batch.size())
                throw std::invalid_argument("Unexpected batch width");
            for (std::size_t p = 0; p < batch.size(); ++p) {
                if constexpr (Read)
                    z.set_poly_points_number(b, p, batch[p]);
                else if (z.get_poly_points_number(b, p) != batch[p])
                    throw std::invalid_argument("Unexpected opening count");
                for (std::size_t j = 0; j < batch[p]; ++j) {
                    typename Proof::field_type::value_type v {};
                    if constexpr (!Read)
                        v = z.get(b, p, j);
                    io.scalar(v);
                    if constexpr (Read)
                        z.set(b, p, j, v);
                }
            }
        }
        io.extent(fri.query_proofs, protocol.lambda);
        for (auto &query : fri.query_proofs) {
            std::uint32_t index = 0;
            if constexpr (!Read)
                index = query.initial_proof.at(0).p.leaf_index();
            io.number(index);
            if (index >= leaves)
                throw std::invalid_argument("Invalid FRI opening index");
            for (std::size_t b = 0; b < layout.size(); ++b) {
                auto &initial = query.initial_proof[b];
                io.extent(initial.values, layout[b].size());
                for (auto &fold : initial.values) {
                    io.extent(fold, 1);
                    for (auto &v : fold[0])
                        io.scalar(v);
                }
                io.path(initial.p, b ? proof.commitments.at(b) : common.commitments.fixed_values, index,
                        std::bit_width(leaves) - 1);
            }
            io.extent(query.round_proofs, rounds);
            for (std::size_t r = 0; r < rounds; ++r) {
                auto &round = query.round_proofs[r];
                io.extent(round.y, 1);
                for (auto &v : round.y[0])
                    io.scalar(v);
                io.path(round.p, fri.fri_roots[r], index % (leaves >> r), std::bit_width(leaves >> r) - 1);
            }
        }
        if constexpr (Read) {
            if (io.pos != data.size())
                throw std::invalid_argument("Trailing execution proof bytes");
        }
    }
}    // namespace execution_proof_wire
