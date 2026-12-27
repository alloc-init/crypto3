//---------------------------------------------------------------------------//
// Copyright (c) 2026 Alloc Init Labs Inc.
// Copyright (c) 2026 [[alloc]init]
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

#ifndef CRYPTO3_BLUEPRINT_R1CS_COMPONENTS_RFC9162_HPP
#define CRYPTO3_BLUEPRINT_R1CS_COMPONENTS_RFC9162_HPP

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <stdexcept>

#include <nil/blueprint/r1cs/components/hashes/sha256/sha256.hpp>
#include <nil/blueprint/r1cs/components/packing.hpp>

namespace nil::blueprint::r1cs::components {

    /**
     * RFC 9162 SHA-256 inclusion for a fixed-size raw leaf and a 64-bit position.
     * The setup chooses 0..64 levels, allowing any nonempty prefix of up to 2^levels
     * leaves whose count fits in uint64_t. All prefixes share the same circuit.
     *
     * Allocate the two high-first, big-endian 128-bit root limbs and the leaf count
     * as public inputs. Supply the leaf and little-endian position as private wires.
     * The circuit checks every input bit, least significant first within each byte.
     */
    template<typename FieldType, std::size_t LeafBytes = 32>
    class rfc9162 {
    public:
        using field_type = FieldType;
        using value_type = typename field_type::value_type;
        using variable_type = typename circuit_builder<field_type>::variable_type;
        using byte_type = typename circuit_builder<field_type>::byte_type;
        using digest_type = typename sha256<field_type>::digest_type;
        using hash_type = std::array<std::uint8_t, 32>;

        struct wires_type {
            std::array<byte_type, LeafBytes> leaf;
            std::array<byte_type, 8> position;
            std::array<variable_type, 2> root_limbs;
            variable_type leaf_count;
        };

        /**
         * Compose on a live builder. The caller controls visibility, including allocating
         * the root and count as public inputs. Omit path in the constraint pass. For the
         * witness supply the compact bottom-up path, omitting promoted levels.
         * Both append_only_merkle_tree<>::path_type and a span of hash_type are accepted.
         * Discard the appended witness on failure. A malformed path can be detected
         * after earlier levels have already been assigned.
         */
        template<typename ConstraintSystem, typename Path = std::span<const hash_type>>
        static void bind(circuit_builder<field_type, ConstraintSystem> &builder, const wires_type &wires,
                         unsigned levels, const Path &path = {}) {
            static_assert(arithmetic<field_type, ConstraintSystem>::field_bits > 128,
                          "The two root limbs require a field modulus greater than 2^128");
            const std::span siblings(path);
            if (levels > 64 || siblings.size() > levels) {
                throw std::invalid_argument("Invalid RFC 9162 capacity or path length");
            }
            // Preflight all input indices before appending wires for the position check.
            check_outputs(wires, builder.num_variables());
            for (const auto &byte : wires.leaf) {
                for (auto bit : byte) {
                    builder.validate_bit_input(bit);
                }
            }
            for (const auto &byte : wires.position) {
                for (auto bit : byte) {
                    builder.validate_bit_input(bit);
                }
            }

            const auto promote = check_position(builder, wires, levels);
            auto node = sha256<field_type>::hash(builder, std::array<std::uint8_t, 1> {0x00}, wires.leaf);
            std::size_t consumed = 0;
            for (unsigned level = 0; level < levels; ++level) {
                const auto direction = wires.position[level / 8][level % 8];
                hash_type sibling {};
                std::array<byte_type, 64> children;
                for (std::size_t i = 0; i < node.size(); ++i) {
                    for (std::size_t j = 0; j < 8; ++j) {
                        // Only witness data depends on promotion. Both paths always compute
                        // a parent and the unused sibling is constrained to all zeros.
                        const auto bit = builder.allocate_bit(
                            [&] {
                                if (i == 0 && j == 0 && builder.value(promote[level]).is_zero()) {
                                    if (consumed == siblings.size()) {
                                        throw std::invalid_argument("Missing RFC 9162 sibling");
                                    }
                                    sibling = siblings[consumed++];
                                }
                                return (sibling[i] >> j) & 1;
                            },
                            "sibling");
                        const auto other = builder.materialize(bit);
                        builder.enforce(promote[level], other, value_type::zero(), "unused sibling");
                        children[i][j] = select(builder, direction, other, node[i][j]);
                        children[i + node.size()][j] = select(builder, direction, node[i][j], other);
                    }
                }
                const auto parent = sha256<field_type>::hash(builder, std::array<std::uint8_t, 1> {0x01}, children);
                for (std::size_t i = 0; i < node.size(); ++i) {
                    for (std::size_t j = 0; j < 8; ++j) {
                        node[i][j] = select(builder, promote[level], node[i][j], parent[i][j]);
                    }
                }
            }
            if (consumed != siblings.size()) {
                throw std::invalid_argument("Excess RFC 9162 siblings");
            }
            packing<field_type>::bind_limbs(builder, node, wires.root_limbs,
                                            packing<field_type>::bit_checks::already_boolean);
        }

        /** Require the root limbs and leaf count to be allocated public inputs. */
        template<typename ConstraintSystem>
        static void generate_constraints(ConstraintSystem &system, const wires_type &wires, unsigned levels) {
            check_outputs(wires, system.primary_input_size);
            circuit_builder<field_type, ConstraintSystem> builder(system);
            bind(builder, wires, levels);
        }

        /**
         * Append a witness for a compact bottom-up path. Supply the preceding assignments
         * excluding wire zero. The public inputs and path must stay valid as auxiliary grows.
         * As with bind(), discard any appended assignments if path processing fails.
         */
        template<typename Path = std::span<const hash_type>>
        static void generate_witness(std::span<const value_type> primary,
                                     crypto3::zk::snark::r1cs_auxiliary_input<field_type> &auxiliary,
                                     const wires_type &wires, unsigned levels, const Path &path) {
            check_outputs(wires, primary.size());
            circuit_builder<field_type> builder(primary, auxiliary);
            // A singleton circuit has no last-index bit assignment to validate this count.
            if (levels == 0 && !builder.value(wires.leaf_count).is_one()) {
                throw std::invalid_argument("RFC 9162 singleton requires a leaf count of one");
            }
            bind(builder, wires, levels, path);
        }

    private:
        using combination_type = typename circuit_builder<field_type>::combination_type;

        static void check_outputs(const wires_type &wires, std::size_t last) {
            for (auto wire : {wires.root_limbs[0], wires.root_limbs[1], wires.leaf_count}) {
                if (wire.index == 0 || wire.index > last) {
                    throw std::invalid_argument("RFC 9162 root or count wire outside the allowed range");
                }
            }
        }

        // Position and promotion are already constrained to be Boolean. Keep a positive
        // output for every selection, including selections on constants or repeated wires.
        template<typename Builder>
        static variable_type select(Builder &builder, variable_type flag, variable_type yes, variable_type no) {
            const auto selected =
                builder.allocate([&] { return builder.value(builder.value(flag).is_one() ? yes : no); });
            builder.enforce(
                [&] {
                    return typename Builder::constraint_type {flag, combination_type {yes} - combination_type {no},
                                                              combination_type {selected} - combination_type {no}};
                },
                "select");
            return selected;
        }

        template<typename Builder>
        static std::array<variable_type, 64> check_position(Builder &builder, const wires_type &wires,
                                                            unsigned levels) {
            const variable_type one {0};
            std::array<variable_type, 64> promote;
            std::uint64_t last_index = 0;
            combination_type count {one};
            variable_type equal_above = one, all_ones = one;
            for (unsigned i = 64; i-- > 0;) {
                const auto p = wires.position[i / 8][i % 8];
                if (i >= levels) {
                    builder.assert_zero(p, "high position bit");
                    continue;
                }
                const auto position = builder.bit(p, "position");
                const auto last = builder.allocate_bit(
                    [&] {
                        if (i + 1 == levels) {
                            const auto n = builder.value(wires.leaf_count).to_integral();
                            if (n == 0 || n > std::numeric_limits<std::uint64_t>::max() ||
                                (levels < 64 && n > (std::uint64_t {1} << levels))) {
                                throw std::invalid_argument("Invalid RFC 9162 leaf count");
                            }
                            last_index = static_cast<std::uint64_t>(n) - 1;
                        }
                        return (last_index >> i) & 1;
                    },
                    "last index");
                const auto last_wire = builder.materialize(last);
                count.add_term(last_wire, value_type {std::uint64_t {1} << i});

                // When higher bits match and last[i] == 0, this is the unpaired left
                // subtree. Requiring p[i] == 0 also rules out position > last at the first
                // differing bit. Under this condition equality continues exactly when
                // promote[i] + equal_above * p[i] is one.
                promote[i] = builder.multiply(equal_above, last.negated().expression(), "promote");
                builder.enforce(promote[i], p, value_type::zero(), "position bound");
                const auto next_equal = builder.allocate([&] {
                    return value_type {builder.value(equal_above).is_one() &&
                                       builder.value(position) == builder.value(last)};
                });
                builder.enforce(equal_above, p, combination_type {next_equal} - combination_type {promote[i]},
                                "equal prefix");
                equal_above = next_equal;
                if (levels == 64) {
                    all_ones = builder.multiply(all_ones, last_wire, "maximum last index");
                }
            }
            builder.assert_equal(count, wires.leaf_count, "leaf count");
            if (levels == 64) {
                // An all-ones last index would admit the unrepresentable count 2^64.
                builder.assert_zero(all_ones, "count overflow");
            }
            return promote;
        }
    };

}    // namespace nil::blueprint::r1cs::components

#endif    // CRYPTO3_BLUEPRINT_R1CS_COMPONENTS_RFC9162_HPP
