//---------------------------------------------------------------------------//
// Copyright (c) 2026 Alloc Init Labs Inc.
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

#define BOOST_TEST_MODULE append_only_merkle_tree_test

#include <nil/crypto3/container/merkle/append_only_tree.hpp>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <limits>
#include <map>
#include <numeric>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {
    using tree_type = nil::crypto3::containers::append_only_merkle_tree<>;
    using digest_type = tree_type::value_type;
    using size_type = tree_type::size_type;

    std::array<std::uint8_t, 32> record(std::uint16_t index) {
        return {static_cast<std::uint8_t>(index), static_cast<std::uint8_t>(index >> 8)};
    }
}    // namespace

// Adapted from the original append-only Merkle tree tests.
// Copyright (c) 2026 [[alloc]init]

BOOST_AUTO_TEST_SUITE(append_only_merkle_tree_tests)

BOOST_AUTO_TEST_CASE(prefix_roots_and_inclusion_paths) {
    // Go golang.org/x/mod/sumdb/tlog v0.23.0 TreeHash and ProveRecord on 32-byte little-endian counters.
    struct test_vector {
        std::uint16_t count;
        const char *root;
    };
    constexpr test_vector vectors[] = {
        {0, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
        {1, "7f9c9e31ac8256ca2f258583df262dbc7d6f68f2a03043d5c99a4ae5a7396ce9"},
        {2, "c184f5dd351d61b11a14e93ccb5fbc8258cd2871a546292bc50e301189cd2df7"},
        {3, "00d963599276e4ee5bc5e90fb94f62705b8ca0969aa90e55134550ee926ddcb8"},
        {4, "d7a29e2bf1d35cb6fb88398cac8371e509bf1a84a4cacd2a23251c0bdf034cec"},
        {5, "712c68eb676d7551c07a6584dad5870768db89c5addabe4fbfb582324d6544c3"},
        {7, "452d87a9af883ba3f94b2841b7d3ff0e63726171cb81293b83b65f6300486474"},
        {8, "c49fcc6d52baa1146a036ee9cb7240769c37791b6afc8de80ffb0619b465a107"},
        {9, "039299989a3176df1c0b1123d58e41774188a0548bd9a15468974992f070de8e"},
        {255, "35ad1763e3245e9ea8c5fe1bfa63fe7dc3be92c2fdf2e7675af235237f212e5f"},
        {256, "c5c003452df213a226c1a7ad1ed2ca4bbe854a60756bc70e2e2cfa8af0e58393"},
        {257, "197a441b950d19258c174bf138a4334a9b24fb15ca0f00d0b316f236a67f4e7f"},
    };
    tree_type tree;
    for (const auto &[count, expected] : vectors) {
        while (tree.size() < count) {
            const auto position = tree.size();
            BOOST_CHECK_EQUAL(tree.append(record(position)), position);
            BOOST_REQUIRE_EQUAL(tree.size(), position + 1);
        }
        BOOST_CHECK_EQUAL(std::to_string(tree.root()), expected);
    }

    for (const auto &[count, expected] : vectors) {
        const auto root = tree.root(count).value();
        BOOST_CHECK_EQUAL(std::to_string(root), expected);
        for (std::uint16_t i = 0; i < count; ++i) {
            const auto path = tree.path(i, count).value();
            BOOST_CHECK(tree_type::verify_inclusion(record(i), i, count, path, root));
        }
        BOOST_CHECK(!tree.path(count, count));
    }
    BOOST_CHECK(tree.path(0, 1).value().empty());
    const auto left = tree.path(1, 5).value();
    BOOST_REQUIRE_EQUAL(left.size(), 3);
    BOOST_CHECK_EQUAL(std::to_string(left[0]), vectors[1].root);
    BOOST_CHECK_EQUAL(std::to_string(left[1]), "fe00ec8575f5ae411b61ff4e1bb444f4eddfdfd91d97b3fd4d9354d5301e106e");
    BOOST_CHECK_EQUAL(std::to_string(left[2]), "becee22db3ca0a480978c670bae81fd4f9970eda14a7aa23b73e7d8600417abb");
    const auto right = tree.path(4, 5).value();
    BOOST_REQUIRE_EQUAL(right.size(), 1);
    BOOST_CHECK_EQUAL(std::to_string(right[0]), vectors[4].root);
}

BOOST_AUTO_TEST_CASE(invalid_paths_and_bounds) {
    tree_type tree;
    for (std::uint16_t i = 0; i < 5; ++i) {
        tree.append(record(i));
    }
    const auto root = tree.root();
    const auto path = tree.path(1, 5).value();
    BOOST_CHECK(!tree_type::verify_inclusion(record(2), 1, 5, path, root));
    BOOST_CHECK(!tree_type::verify_inclusion(record(1), 0, 5, path, root));
    BOOST_CHECK(!tree_type::verify_inclusion(record(1), 1, 5, path, digest_type {}));
    BOOST_CHECK(!tree_type::verify_inclusion(record(1), 1, 4, path, root));
    BOOST_CHECK(!tree_type::verify_inclusion(record(1), 5, 5, path, root));
    BOOST_CHECK(!tree_type::verify_inclusion(record(0), 0, 0, {}, tree.root(0).value()));

    auto changed = path;
    changed.front().back() ^= 1;
    BOOST_CHECK(!tree_type::verify_inclusion(record(1), 1, 5, changed, root));
    changed = path;
    std::reverse(changed.begin(), changed.end());
    BOOST_CHECK(!tree_type::verify_inclusion(record(1), 1, 5, changed, root));
    changed = path;
    changed.pop_back();
    BOOST_CHECK(!tree_type::verify_inclusion(record(1), 1, 5, changed, root));
    changed = path;
    changed.push_back(root);
    BOOST_CHECK(!tree_type::verify_inclusion(record(1), 1, 5, changed, root));

    constexpr auto max_count = std::numeric_limits<size_type>::max();
    BOOST_CHECK(!tree.root(max_count));
    BOOST_CHECK(!tree.path(0, max_count));
    BOOST_CHECK(!tree.path(max_count, 5));
    BOOST_CHECK(!tree.truncate(6));
    BOOST_CHECK_EQUAL(tree.size(), 5);
    BOOST_CHECK(tree.root() == root);
}

BOOST_AUTO_TEST_CASE(truncate_and_replace_suffix) {
    tree_type tree;
    tree_type rebuilt;
    for (std::uint16_t i = 0; i < 17; ++i) {
        tree.append(record(i));
        if (i < 7) {
            rebuilt.append(record(i));
        }
    }
    const auto prefix = rebuilt.root();
    BOOST_REQUIRE(tree.truncate(7));
    BOOST_CHECK_EQUAL(tree.size(), 7);
    BOOST_CHECK(tree.root() == prefix);
    BOOST_CHECK(!tree.root(8));
    BOOST_CHECK(!tree.path(0, 8));
    BOOST_CHECK(tree.truncate(7));
    for (std::uint16_t i = 7; i < 17; ++i) {
        BOOST_CHECK_EQUAL(tree.append(record(i + 20)), i);
        rebuilt.append(record(i + 20));
        BOOST_CHECK(tree.root() == rebuilt.root());
        BOOST_CHECK(tree.path(i, i + 1) == rebuilt.path(i, i + 1));
    }
    BOOST_CHECK(tree.root(7) == prefix);
    BOOST_REQUIRE(tree.truncate(0));
    BOOST_CHECK_EQUAL(tree.size(), 0);
    BOOST_CHECK(tree.root() == tree_type {}.root());
    BOOST_CHECK_EQUAL(tree.append(record(0)), 0);
    BOOST_CHECK_EQUAL(tree.append(record(0)), 1);
}

BOOST_AUTO_TEST_CASE(external_store) {
    std::map<std::pair<std::uint8_t, size_type>, digest_type> nodes;
    const auto read = [&](std::uint8_t level, size_type index) { return nodes.at({level, index}); };
    const auto write = [&](std::uint8_t level, size_type index, const digest_type &node) {
        BOOST_CHECK(nodes.emplace(std::pair {level, index}, node).second);
    };
    tree_type tree;
    for (std::uint16_t i = 0; i < 9; ++i) {
        tree_type::append_record(
            i, record(i),
            [&](std::uint8_t level, size_type index) {
                BOOST_CHECK(!nodes.contains({level, index + 1}));
                return read(level, index);
            },
            write);
        tree.append(record(i));
    }
    BOOST_CHECK_THROW(tree_type::append_record(std::numeric_limits<size_type>::max(), record(0), read, write),
                      std::length_error);
    const auto fail_read = [](std::uint8_t, size_type) -> digest_type { throw std::runtime_error("read failed"); };
    BOOST_CHECK_THROW(tree_type::append_record(9, record(9), fail_read, write), std::runtime_error);
    unsigned writes = 0;
    const auto fail_write = [&](std::uint8_t level, size_type, const digest_type &) {
        ++writes;
        if (level == 1) {
            throw std::runtime_error("write failed");
        }
    };
    BOOST_CHECK_THROW(tree_type::append_record(9, record(9), read, fail_write), std::runtime_error);
    BOOST_CHECK_EQUAL(writes, 2);

    // Nine leaves, four pairs, two groups of four and one group of eight.
    BOOST_CHECK_EQUAL(nodes.size(), 16);
    for (size_type count = 0; count <= tree.size(); ++count) {
        BOOST_CHECK(tree_type::prefix_root(count, read) == tree.root(count));
        for (size_type i = 0; i < count; ++i) {
            BOOST_CHECK(tree_type::inclusion_path(i, count, read) == tree.path(i, count));
        }
    }
}

BOOST_AUTO_TEST_CASE(full_width_counts) {
    // With identical records, one complete subtree per level suffices to simulate the full 64-bit range.
    constexpr auto max_count = std::numeric_limits<size_type>::max();
    std::vector<digest_type> complete;
    const auto read = [&](std::uint8_t level, size_type index) {
        BOOST_REQUIRE_LT(level, 64);
        BOOST_CHECK_LT(index, max_count >> level);
        return complete.at(level);
    };
    const auto write = [&](std::uint8_t level, size_type index, const digest_type &node) {
        if (index == 0) {
            BOOST_REQUIRE_EQUAL(level, complete.size());
            complete.push_back(node);
        } else {
            BOOST_CHECK(complete.at(level) == node);
        }
    };
    for (unsigned level = 0; level < 64; ++level) {
        tree_type::append_record((size_type {1} << level) - 1, record(0), read, write);
    }
    BOOST_REQUIRE_EQUAL(complete.size(), 64);

    const auto root = tree_type::prefix_root(max_count, read);
    const auto first = tree_type::inclusion_path(0, max_count, read).value();
    const auto last = tree_type::inclusion_path(max_count - 1, max_count, read).value();
    BOOST_CHECK_EQUAL(first.size(), 64);
    BOOST_CHECK_EQUAL(last.size(), 63);
    BOOST_CHECK(tree_type::verify_inclusion(record(0), 0, max_count, first, root));
    BOOST_CHECK(tree_type::verify_inclusion(record(0), max_count - 1, max_count, last, root));
    BOOST_CHECK(!tree_type::verify_inclusion(record(0), max_count - 1, max_count, {}, root));
}

BOOST_AUTO_TEST_CASE(byte_records_and_hash_type) {
    // Python hashlib over RFC 9162 tagged inputs, an empty record followed by bytes 0 through 64.
    std::array<std::uint8_t, 65> bytes;
    std::iota(bytes.begin(), bytes.end(), 0);
    tree_type tree;
    tree.append({});
    BOOST_CHECK_EQUAL(std::to_string(tree.root()), "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d");
    tree.append(bytes);
    BOOST_CHECK_EQUAL(std::to_string(tree.root()), "37692c49440e56e588993eb0e541942e908e5dcaf858172bffae38a25dfb4427");
    nil::crypto3::containers::append_only_merkle_tree<nil::crypto3::hashes::sha2<512>> wide;
    wide.append({});
    wide.append(bytes);
    BOOST_CHECK_EQUAL(std::to_string(wide.root()),
                      "4b57f74825068f7a853c754c2f960b32684964512d6cff0dede063a6f10bfd8e"
                      "6e0122e5820f4dbe58dea50a1203bef5737054135208cc1a7ea28ad64a2e8be1");
}

BOOST_AUTO_TEST_SUITE_END()
