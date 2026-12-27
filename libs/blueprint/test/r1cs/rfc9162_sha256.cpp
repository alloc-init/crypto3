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

#define BOOST_TEST_MODULE r1cs_rfc9162_sha256_test

#include <nil/blueprint/r1cs/components/merkle/rfc9162.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <stdexcept>
#include <string_view>
#include <vector>

#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/fields/bls12/scalar_field.hpp>
#include <nil/crypto3/container/merkle/append_only_tree.hpp>

namespace {
    namespace r1cs = nil::blueprint::r1cs;
    using field_type = nil::crypto3::algebra::fields::bls12_scalar_field<381>;
    using system_type = nil::crypto3::zk::snark::r1cs_constraint_system<field_type>;
    using builder_type = r1cs::circuit_builder<field_type>;
    using membership = r1cs::components::rfc9162<field_type>;
    using tree_type = nil::crypto3::containers::append_only_merkle_tree<>;
    using hash_type = membership::hash_type;
    using variable_type = membership::variable_type;
    using value_type = membership::value_type;
    using assignment = std::vector<value_type>;

    constexpr std::size_t public_size = 3, private_size = (32 + 8) * 8;

    hash_type record(std::uint8_t index) {
        return {index};
    }

    template<typename Gadget = membership>
    auto make_wires() {
        typename Gadget::wires_type wires;
        wires.root_limbs = {1, 2};
        wires.leaf_count = variable_type {3};
        std::size_t next = public_size;
        const auto allocate = [&](auto &bytes) {
            for (auto &byte : bytes) {
                for (auto &bit : byte) {
                    bit = variable_type {++next};
                }
            }
        };
        allocate(wires.leaf);
        allocate(wires.position);
        return wires;
    }

    assignment statement(const hash_type &root, std::uint64_t count) {
        assignment primary {0, 0, count};
        for (std::size_t i = 0; i < root.size(); ++i) {
            auto &limb = primary[i / 16];
            limb = limb * value_type {256} + value_type {root[i]};
        }
        return primary;
    }

    assignment inputs(std::span<const std::uint8_t> leaf, std::uint64_t position) {
        assignment auxiliary;
        for (auto byte : leaf) {
            for (unsigned i = 0; i < 8; ++i) {
                auxiliary.emplace_back((byte >> i) & 1);
            }
        }
        for (unsigned i = 0; i < 64; ++i) {
            auxiliary.emplace_back((position >> i) & 1);
        }
        return auxiliary;
    }

    tree_type native_tree() {
        tree_type tree;
        for (std::uint8_t i = 0; i < 8; ++i) {
            tree.append(record(i));
        }
        return tree;
    }

    struct fixture {
        const membership::wires_type wires = make_wires();
        system_type system;

        fixture() {
            system.primary_input_size = public_size;
            system.auxiliary_input_size = private_size;
            membership::generate_constraints(system, wires, 3);
            BOOST_REQUIRE(system.is_valid());
        }

        bool accepts(const hash_type &leaf, std::uint64_t position, std::uint64_t count, const hash_type &root,
                     const tree_type::path_type &path) const {
            const auto primary = statement(root, count);
            auto auxiliary = inputs(leaf, position);
            membership::generate_witness(primary, auxiliary, wires, 3, path);
            BOOST_REQUIRE_EQUAL(auxiliary.size(), system.auxiliary_input_size);
            return system.is_satisfied(primary, auxiliary);
        }
    };

    // Store only the position/count rows of a 64-level circuit. Stream all SHA-256
    // and packing rows against the witness instead of building a multi-million-row matrix.
    struct row_checker {
        const assignment &primary;
        const assignment &auxiliary;
        std::size_t primary_input_size = public_size;
        std::size_t auxiliary_input_size = private_size;
        bool satisfied = true;
        std::vector<builder_type::constraint_type> prefix;

        void add_constraint(const builder_type::constraint_type &row) {
            if (prefix.size() < 64 * 6 + 2) {
                prefix.push_back(row);
            }
            satisfied = satisfied && row.is_satisfied(primary, auxiliary);
        }
    };
}    // namespace

BOOST_AUTO_TEST_SUITE(r1cs_rfc9162_sha256_test_suite)

BOOST_AUTO_TEST_CASE(all_paths_in_native_prefixes) {
    const fixture f;
    const auto tree = native_tree();
    for (std::uint8_t count = 1; count <= tree.size(); ++count) {
        const auto root = tree.root(count).value();
        for (std::uint8_t position = 0; position < count; ++position) {
            const auto path = tree.path(position, count).value();
            BOOST_CHECK(f.accepts(record(position), position, count, root, path));
        }
    }
}

BOOST_AUTO_TEST_CASE(rejects_altered_statements_and_paths) {
    const fixture f;
    const auto tree = native_tree();
    const auto root = tree.root(5).value();
    const auto path = tree.path(1, 5).value();
    BOOST_REQUIRE_EQUAL(path.size(), 3);
    auto changed_root = root;
    changed_root[3] ^= 1;
    BOOST_CHECK(!f.accepts(record(1), 1, 5, changed_root, path));
    BOOST_CHECK(!f.accepts(record(0), 1, 5, root, path));
    BOOST_CHECK(!f.accepts(record(1), 0, 5, root, path));
    BOOST_CHECK(!f.accepts(record(1), 9, 5, root, path));
    auto altered = path;
    altered.back()[31] ^= 1;
    BOOST_CHECK(!f.accepts(record(1), 1, 5, root, altered));
    altered = path;
    std::reverse(altered.begin(), altered.end());
    BOOST_CHECK(!f.accepts(record(1), 1, 5, root, altered));

    // The fifth leaf has no sibling on its first two levels. A sixth leaf
    // would require one additional sibling even with the same tree capacity.
    const auto short_path = tree.path(4, 5).value();
    BOOST_REQUIRE_EQUAL(short_path.size(), 1);
    BOOST_CHECK(!f.accepts(record(4), 5, 5, root, short_path));
    BOOST_CHECK_THROW(f.accepts(record(4), 4, 5, root, {}), std::invalid_argument);
    auto longer = short_path;
    longer.insert(longer.begin(), tree_type::value_type {});
    BOOST_CHECK_THROW(f.accepts(record(4), 4, 5, root, longer), std::invalid_argument);
    BOOST_CHECK_THROW(f.accepts(record(4), 4, 6, root, short_path), std::invalid_argument);
    BOOST_CHECK(!f.accepts(record(4), 4, 6, root, longer));
    BOOST_CHECK_THROW(f.accepts(record(0), 0, 0, root, {}), std::invalid_argument);
    BOOST_CHECK_THROW(f.accepts(record(0), 0, 9, root, {}), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(live_builder_binds_promotions_and_root_limbs) {
    const auto tree = native_tree();
    auto primary = statement(tree.root(5).value(), 5);
    auto auxiliary = inputs(record(4), 4);
    const auto wires = make_wires();
    system_type system;
    system.primary_input_size = primary.size();
    system.auxiliary_input_size = auxiliary.size();
    std::vector<std::size_t> sibling_indices;
    builder_type constraints(system, [&](std::string_view name, const auto &row) {
        if (name == "sibling") {
            sibling_indices.push_back(row.a.terms.at(0).index - public_size - 1);
        }
    });
    membership::bind(constraints, wires, 3);
    builder_type witness(primary, auxiliary);
    const std::array<hash_type, 1> path {tree.root(4).value()};
    membership::bind(witness, wires, 3, std::span<const hash_type>(path));
    BOOST_REQUIRE(system.is_satisfied(primary, auxiliary));
    BOOST_REQUIRE_EQUAL(sibling_indices.size(), 3 * 256);
    BOOST_REQUIRE(auxiliary.at(sibling_indices.front()).is_zero());
    // The first three auxiliaries per level are the last-index, promotion and equality bits.
    for (auto index : {private_size, private_size + 1, private_size + 2, private_size + 9, sibling_indices.front(),
                       sibling_indices.back(), auxiliary.size() - 1}) {
        auto &bit = auxiliary.at(index);
        bit = value_type::one() - bit;
        BOOST_CHECK(!system.is_satisfied(primary, auxiliary));
        bit = value_type::one() - bit;
    }
    for (auto &value : primary) {
        value += value_type::one();
        BOOST_CHECK(!system.is_satisfied(primary, auxiliary));
        value -= value_type::one();
    }
    std::swap(primary[0], primary[1]);
    BOOST_CHECK(!system.is_satisfied(primary, auxiliary));
}

BOOST_AUTO_TEST_CASE(zero_levels_and_empty_record) {
    using singleton = r1cs::components::rfc9162<field_type, 0>;
    tree_type tree;
    tree.append({});
    const auto wires = make_wires<singleton>();
    auto primary = statement(tree.root(), 1);
    auto auxiliary = inputs({}, 0);
    system_type system;
    system.primary_input_size = primary.size();
    system.auxiliary_input_size = auxiliary.size();
    singleton::generate_constraints(system, wires, 0);
    singleton::generate_witness(primary, auxiliary, wires, 0, {});
    BOOST_REQUIRE(system.is_satisfied(primary, auxiliary));
    auxiliary[63] = value_type::one();
    BOOST_CHECK(!system.is_satisfied(primary, auxiliary));
    auxiliary = inputs({}, 0);
    const std::array<hash_type, 1> extra {};
    BOOST_CHECK_THROW(singleton::generate_witness(primary, auxiliary, wires, 0, extra), std::invalid_argument);
    primary[2] = value_type {2};
    BOOST_CHECK_THROW(singleton::generate_witness(primary, auxiliary, wires, 0, {}), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(checked_wire_ranges_and_values) {
    system_type system;
    system.primary_input_size = public_size;
    system.auxiliary_input_size = private_size;
    const assignment primary {0, 0, 1};
    assignment auxiliary(private_size, value_type::zero());
    auto wires = make_wires();
    const auto reject = [&](unsigned levels) {
        BOOST_CHECK_THROW(membership::generate_constraints(system, wires, levels), std::invalid_argument);
        BOOST_CHECK_THROW(membership::generate_witness(primary, auxiliary, wires, levels, {}), std::invalid_argument);
        BOOST_CHECK_EQUAL(system.auxiliary_input_size, private_size);
        BOOST_CHECK_EQUAL(system.num_constraints(), 0);
        BOOST_CHECK_EQUAL(auxiliary.size(), private_size);
    };
    reject(65);
    for (auto wire : {&wires.root_limbs[0], &wires.root_limbs[1], &wires.leaf_count}) {
        const auto saved = *wire;
        *wire = variable_type {0};
        reject(3);
        *wire = variable_type {public_size + 1};
        reject(3);
        *wire = saved;
    }
    for (auto wire : {&wires.leaf.back().back(), &wires.position.front().front(), &wires.position.back().back()}) {
        const auto saved = *wire;
        *wire = variable_type {system.num_variables() + 1};
        reject(3);
        *wire = saved;
        auto &bit = auxiliary.at(wire->index - public_size - 1);
        bit = value_type {2};
        BOOST_CHECK_THROW(membership::generate_witness(primary, auxiliary, wires, 3, {}), std::invalid_argument);
        BOOST_CHECK_EQUAL(auxiliary.size(), private_size);
        bit = value_type::zero();
    }
}

BOOST_AUTO_TEST_CASE(maximum_leaf_count) {
    // Use the native external-node interface for a synthetic prefix of UINT64_MAX
    // records, with a real leaf at its last position and a fixed hash for each sibling.
    constexpr auto count = std::numeric_limits<std::uint64_t>::max();
    constexpr auto position = count - 1;
    const auto leaf = record(42);
    tree_type singleton;
    singleton.append(leaf);
    const auto read = [&](std::uint8_t level, std::uint64_t index) {
        if (level == 0 && index == position) {
            return singleton.root();
        }
        tree_type::value_type result {};
        result[0] = level;
        return result;
    };
    const auto root = tree_type::prefix_root(count, read);
    const auto path = tree_type::inclusion_path(position, count, read).value();
    BOOST_REQUIRE_EQUAL(path.size(), 63);
    BOOST_REQUIRE(tree_type::verify_inclusion(leaf, position, count, path, root));

    const auto wires = make_wires();
    auto primary = statement(root, count);
    auto auxiliary = inputs(leaf, position);
    membership::generate_witness(primary, auxiliary, wires, 64, path);
    row_checker stream {primary, auxiliary};
    membership::generate_constraints(stream, wires, 64);
    BOOST_REQUIRE_EQUAL(stream.auxiliary_input_size, auxiliary.size());
    BOOST_REQUIRE(stream.satisfied);

    // With all 64 last-index bits set, count = 2^64. The final overflow row
    // must reject this even when the last-index decomposition is consistent.
    primary[2] += value_type::one();
    auxiliary = inputs(leaf, 0);
    BOOST_CHECK_THROW(membership::generate_witness(primary, auxiliary, wires, 64, {}), std::invalid_argument);
    BOOST_REQUIRE_EQUAL(auxiliary.size(), private_size);
    for (unsigned i = 0; i < 64; ++i) {
        auxiliary.insert(auxiliary.end(), {1, 0, 0, 1});
    }
    BOOST_REQUIRE_EQUAL(stream.prefix.size(), 64 * 6 + 2);
    for (std::size_t i = 0; i + 1 < stream.prefix.size(); ++i) {
        BOOST_REQUIRE(stream.prefix[i].is_satisfied(primary, auxiliary));
    }
    BOOST_CHECK(!stream.prefix.back().is_satisfied(primary, auxiliary));
}

BOOST_AUTO_TEST_SUITE_END()
