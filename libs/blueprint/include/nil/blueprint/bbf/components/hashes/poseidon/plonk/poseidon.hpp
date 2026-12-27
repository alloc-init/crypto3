//---------------------------------------------------------------------------//
// Copyright (c) 2023 Alexey Yashunsky <a.yashunsky@nil.foundation>
// Copyright (c) 2023 Dmitrii Tabalin <d.tabalin@nil.foundation>
// Copyright (c) 2024 Antoine Cyr <antoinecyr@nil.foundation>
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

#ifndef CRYPTO3_BLUEPRINT_BBF_COMPONENTS_HASHES_POSEIDON_PLONK_HPP
#define CRYPTO3_BLUEPRINT_BBF_COMPONENTS_HASHES_POSEIDON_PLONK_HPP

#include <algorithm>
#include <array>
#include <cstddef>
#include <limits>
#include <numeric>
#include <span>
#include <stdexcept>
#include <type_traits>
#include <vector>

#include <nil/blueprint/bbf/components/algebra/fields/canonical_field_bytes.hpp>
#include <nil/blueprint/bbf/components/hashes/poseidon/plonk/poseidon_constants.hpp>
#include <nil/blueprint/bbf/generic.hpp>

namespace nil {
    namespace blueprint {
        namespace bbf {
            namespace components {
                namespace detail {
                    // Preserve the compact three-word layout and one row per round for larger permutations.
                    template<typename Policy>
                    consteval auto default_poseidon_layout() {
                        if constexpr (requires{typename Policy::permutation_policy; }) {
                            return default_poseidon_layout<typename Policy::permutation_policy>();
                        } else if constexpr (Policy::state_words <= 3) {
                            return witness_layout::flexible{};
                        } else {
                            return witness_layout::fixed < 2 * Policy::state_words >  {
                            };
                        }
                    }

                    // A frame may contain both witness cells and fixed values, including zero.
                    // Allocating a zero-initialized witness alone does not constrain its value.
                    template<typename Field, GenerationStage stage>
                    void link_poseidon_input(generic_component<Field, stage> &circuit,
                                             const typename generic_component<Field, stage>::TYPE &cell,
                                             const typename generic_component<Field, stage>::TYPE &source) {
                        if constexpr (stage == GenerationStage::constraints) {
                            using var = typename generic_component<Field, stage>::TYPE::variable_type;
                            if (crypto3::zk::snark::expression_is_variable_visitor<var>::is_var(source)) {
                                circuit.copy_constrain(cell, source);
                            } else {
                                circuit.constrain(cell - source);
                            }
                        }
                    }
                } // namespace detail

                template<typename FieldType,
                         GenerationStage stage,
                         typename Policy = detail::default_poseidon_policy<FieldType>,
                         typename Layout = decltype(detail::default_poseidon_layout<Policy>())>
                class poseidon : public generic_component<FieldType, stage> {
                    using base = generic_component<FieldType, stage>;
                    static_assert(std::is_same_v<FieldType, typename Policy::field_type>);
                    static constexpr bool pasta = std::is_same_v<Policy, detail::pasta_poseidon_policy<FieldType>>;
                    static_assert(pasta || crypto3::hashes::detail::Poseidon1Policy<Policy>);
                    static constexpr std::size_t width = Policy::state_words;
                    static constexpr std::size_t rounds = Policy::full_rounds + Policy::part_rounds;

                public:
                    using layout_type = Layout;
                    using typename base::context_type;
                    using typename base::table_params;
                    using typename base::TYPE;
                    using state_type = std::array<TYPE, width>;

                    struct input_type {
                        std::vector<TYPE> state;
                    };

                    TYPE input[width];
                    TYPE res[width];

                    static constexpr table_params get_minimal_requirements() {
                        if constexpr (Layout::is_fixed) {
                            static_assert(Layout::witness_columns >= 2 * width);
                            return {Layout::witness_columns, 1, pasta ? 0 : width, rounds + 1};
                        } else {
                            constexpr std::size_t witnesses = std::max<std::size_t>(10, width);
                            return {witnesses, 1, 0, ((rounds + 2) * width + witnesses - 1) / witnesses};
                        }
                    }

                    static void allocate_public_inputs(context_type &ctx, input_type &data) {
                        if constexpr (stage == GenerationStage::constraints) {
                            data.state.resize(width);
                        }
                        check_width(data.state.size());
                        for (std::size_t i = 0; i < width; ++i) {
                            ctx.allocate(data.state[i], 0, i, column_type::public_input);
                        }
                    }

                    poseidon(context_type &ctx, const input_type &data, bool make_links = true) : poseidon(
                        ctx, std::span<const TYPE>(data.state), make_links) {
                    }

                    poseidon(context_type &ctx, std::span<const TYPE> words, bool make_links = true) : base(
                        ctx, !Layout::is_fixed) {
                        check_width(words.size());
                        for (std::size_t i = 0; i < width; ++i) {
                            if constexpr (stage == GenerationStage::assignment) {
                                input[i] = words[i];
                            }
                            if constexpr (Layout::is_fixed) {
                                this->allocate(input[i], i, 0);
                            } else {
                                this->allocate(input[i]);
                            }
                            if (make_links) {
                                detail::link_poseidon_input(*this, input[i], words[i]);
                            }
                            res[i] = input[i];
                        }

                        if constexpr (pasta) {
                            permute(Policy::constants::mds, Policy::constants::round_constant);
                        } else {
                            const auto &constants = crypto3::hashes::detail::poseidon1_constants_data<Policy>::get();
                            permute(constants.mds_matrix, constants.round_constants);
                        }
                    }

                private:
                    static void check_width(std::size_t size) {
                        if (size != width) {
                            throw std::invalid_argument("Poseidon input must match the policy state width");
                        }
                    }

                    void permute(const auto &mds, const auto &constants) {
                        for (std::size_t round = 0; round < rounds; ++round) {
                            const bool full =
                                    round < Policy::full_rounds / 2 || round >= Policy::full_rounds / 2 +
                                    Policy::part_rounds;
                            state_type nonlinear;
                            for (std::size_t i = 0; i < width; ++i) {
                                TYPE x = res[i];
                                if constexpr (!pasta) {
                                    TYPE constant = constants[round][i];
                                    if constexpr (Layout::is_fixed) {
                                        this->allocate(constant, i, round, column_type::constant);
                                    }
                                    x += constant;
                                }
                                if (full || i == 0) {
                                    if constexpr (Layout::is_fixed && Policy::sbox_power == 5) {
                                        TYPE square = x * x;
                                        x = square * square * x;
                                    } else {
                                        x = x.pow(Policy::sbox_power);
                                    }
                                }
                                nonlinear[i] = x;
                                if constexpr (Layout::is_fixed) {
                                    this->allocate(nonlinear[i], width + i, round);
                                }
                            }
                            for (std::size_t i = 0; i < width; ++i) {
                                TYPE mixed = nonlinear[0] * mds[i][0];
                                for (std::size_t j = 1; j < width; ++j) {
                                    mixed += nonlinear[j] * mds[i][j];
                                }
                                if constexpr (pasta) {
                                    mixed += constants[round][i];
                                }
                                if constexpr (Layout::is_fixed) {
                                    this->allocate(mixed, i, round + 1);
                                } else {
                                    this->allocate(mixed);
                                }
                                res[i] = mixed;
                            }
                        }
                    }
                };

                // Byte policies supply packing, padding and frame chaining just as in hashes::poseidon.
                // Each frame is constrained by the field component above.
                template<typename FieldType, GenerationStage stage, typename BytePolicy, typename Layout>
                    requires crypto3::hashes::detail::Poseidon1Policy < typename BytePolicy::permutation_policy >
                class poseidon<FieldType, stage, BytePolicy, Layout> : public generic_component<FieldType, stage> {
                    using base = generic_component<FieldType, stage>;
                    using permutation = poseidon<FieldType, stage, typename BytePolicy::permutation_policy, Layout>;
                    static constexpr auto frame = permutation::get_minimal_requirements();
                    static_assert(BytePolicy::word_bits == 8 && BytePolicy::digest_bits == 256);
                    static_assert(8 * BytePolicy::chunk_bytes < FieldType::modulus_bits);

                public:
                    using typename base::context_type;
                    using typename base::table_params;
                    using typename base::TYPE;
                    static constexpr std::size_t digest_bytes = BytePolicy::digest_bits / 8;
                    using layout_type = Layout;
                    using digest_type = std::array<TYPE, digest_bytes>;
                    static constexpr std::size_t witness_columns =
                            std::max({frame.witnesses, BytePolicy::chunk_bytes + 1, digest_bytes});
                    static constexpr std::size_t constant_columns = frame.constants;
                    digest_type digest;

                    static constexpr std::size_t get_rows(std::size_t length) {
                        if (length == 0) {
                            return 1;
                        }
                        return BytePolicy::chunk_count(length) + BytePolicy::frame_count(length) * frame.rows +
                               digest_bytes;
                    }

                    // For a standalone proof the public column is the payload followed by the claimed digest.
                    struct input_type {
                        std::vector<TYPE> payload;
                        digest_type output;
                    };

                    static table_params get_minimal_requirements(std::size_t size) {
                        if (size > std::numeric_limits<std::size_t>::max() - digest_bytes) {
                            throw std::length_error("Poseidon payload exceeds the addressable circuit size");
                        }
                        return {witness_columns, 1, constant_columns, std::max(size + digest_bytes, get_rows(size))};
                    }

                    static void allocate_public_inputs(context_type &ctx, input_type &data, std::size_t size) {
                        if constexpr (stage == GenerationStage::constraints) {
                            data.payload.resize(size);
                        }
                        if (data.payload.size() != size) {
                            throw std::invalid_argument("Poseidon payload size differs from setup");
                        }
                        std::size_t row = 0;
                        for (auto &byte: data.payload) {
                            ctx.allocate(byte, 0, row++, column_type::public_input);
                        }
                        for (auto &byte: data.output) {
                            ctx.allocate(byte, 0, row++, column_type::public_input);
                        }
                    }

                    poseidon(context_type &ctx, const input_type &data, std::size_t) : base(ctx, false) {
                        hash(ctx, data.payload, true);
                        for (std::size_t i = 0; i < digest.size(); ++i) {
                            this->copy_constrain(digest[i], data.output[i]);
                        }
                    }

                    // Embedded callers supply range-checked bytes and may include fixed framing bytes.
                    poseidon(context_type &ctx, std::span<const TYPE> encoded) : base(ctx, false) {
                        hash(ctx, encoded, false);
                    }

                private:
                    void hash(context_type &ctx, std::span<const TYPE> encoded, bool check_bytes) {
                        std::size_t row = 0;
                        typename BytePolicy::template frames<TYPE> frames;
                        std::vector<std::size_t> columns(frame.witnesses);
                        std::iota(columns.begin(), columns.end(), 0);
                        const auto permute = [&](typename permutation::state_type &state) {
                            auto frame_ctx = ctx.subcontext(columns, row, frame.rows);
                            const permutation component(frame_ctx, state);
                            std::copy_n(component.res, state.size(), state.begin());
                            row += frame.rows;
                        };
                        const auto local = [&](const TYPE &source, std::size_t column) {
                            TYPE cell;
                            if constexpr (stage == GenerationStage::assignment) {
                                cell = source;
                            }
                            this->allocate(cell, column, row);
                            detail::link_poseidon_input(*this, cell, source);
                            if (check_bytes) {
                                this->lookup(cell, "byte_range_table/full");
                            }
                            return cell;
                        };
                        for (std::size_t start = 0; start < encoded.size(); start += BytePolicy::chunk_bytes) {
                            const auto count = std::min(BytePolicy::chunk_bytes, encoded.size() - start);
                            frames.absorb(
                                [&] {
                                    TYPE packed = BytePolicy::template pack<TYPE>(
                                        count, [&](std::size_t i) { return local(encoded[start + i], i); });
                                    this->allocate(packed, BytePolicy::chunk_bytes, row++);
                                    return packed;
                                },
                                permute);
                        }
                        const auto word = frames.finish(permute);
                        if (encoded.empty()) {
                            for (std::size_t i = 0; i < digest.size(); ++i) {
                                digest[i] = local(word, i);
                            }
                        } else {
                            digest = canonical_field_bytes<FieldType, stage>(*this, word, row);
                        }
                    }
                };
            }
        }
    }
} // namespace nil::blueprint::bbf::components

#endif    // CRYPTO3_BLUEPRINT_BBF_COMPONENTS_HASHES_POSEIDON_PLONK_HPP
