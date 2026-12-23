//---------------------------------------------------------------------------//
// Copyright (c) 2023 Polina Chernyshova <pockvokhbtra@nil.foundation>
//               2024 Valeh Farzaliyev <estoniaa@nil.foundation>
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

#define BOOST_TEST_MODULE plonk_keccak_static_test

#include <array>
#include <cstdint>
#include <numeric>
#include <string>
#include <vector>

#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/curves/alt_bn128.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/alt_bn128.hpp>
#include <nil/crypto3/hash/algorithm/hash.hpp>
#include <nil/crypto3/hash/keccak.hpp>
#include <nil/blueprint/components/hashes/keccak/keccak_static.hpp>

#include "../../test_plonk_component.hpp"

template<typename Field, std::size_t Witnesses>
void check_keccak(const std::vector<std::uint8_t> &bytes, bool range_check = true) {
    using system_type = nil::crypto3::zk::snark::plonk_constraint_system<Field>;
    using component_type = nil::blueprint::components::keccak_static<system_type>;
    using hash_type = nil::crypto3::hashes::keccak_1600<256>;
    using value_type = typename Field::value_type;
    using var = typename component_type::var;
    std::vector<value_type> words((bytes.size() + 7) / 8);
    const auto leading_bytes = words.size() * 8 - bytes.size();
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        auto &word = words[(leading_bytes + i) / 8];
        word = word * 256 + bytes[i];
    }
    typename component_type::input_type input;
    for (std::size_t i = 0; i < words.size(); ++i) {
        input.message.emplace_back(0, i, false, var::column_type::public_input);
    }
    const typename hash_type::digest_type digest = nil::crypto3::hash<hash_type>(bytes);
    if (bytes.empty()) {
        BOOST_REQUIRE_EQUAL(std::to_string(digest), "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
    }
    const auto check_result = [&digest](auto &assignment, auto &result) {
        for (std::size_t lane = 0; lane < result.final_inner_state.size(); ++lane) {
            std::uint64_t expected = 0;
            for (std::size_t i = 0; i < 8; ++i) {
                expected |= std::uint64_t(digest[8 * lane + i]) << (8 * i);
            }
            BOOST_TEST_CONTEXT("digest lane " << lane) {
                BOOST_CHECK_EQUAL(var_value(assignment, result.final_inner_state[lane]), value_type(expected));
            }
        }
    };
    std::array<std::uint32_t, Witnesses> witnesses;
    std::iota(witnesses.begin(), witnesses.end(), 0);
    const std::array<std::uint32_t, 1> column = {0};
    const auto bits = bytes.size() * 8;
    const std::size_t permutation_limit = 7;
    component_type component(witnesses, column, column, words.size(), bits, range_check, permutation_limit);
    // Column zero holds round constants. The lookup packer uses three more columns.
    const auto gates = component_type::get_gate_manifest(Witnesses, words.size(), bits, range_check, permutation_limit)
                           .get_gates_amount();
    const auto selectors = gates + component.component_lookup_tables().size();
    nil::crypto3::zk::snark::plonk_table_description<Field> desc(Witnesses, 1, 4, selectors);
    // The empty message has no input variables to connect to the digest.
    using connectedness_type = nil::blueprint::connectedness_check_type::type;
    const auto connectedness = bytes.empty() ? connectedness_type::NONE : connectedness_type::STRONG;
    nil::crypto3::test_component<component_type, Field, hash_type, 1>(
        component, desc, words, check_result, input, connectedness, words.size(), bits, range_check, permutation_limit);
}

BOOST_AUTO_TEST_SUITE(bn254_test_suite)
using field_type = nil::crypto3::algebra::curves::alt_bn128_254::base_field_type;

BOOST_AUTO_TEST_CASE(empty_keccak) {
    check_keccak<field_type, 9>({});
    check_keccak<field_type, 15>({}, false);
}

BOOST_AUTO_TEST_CASE(keccak_9_columns) {
    for (std::size_t size = 1; size <= 22; ++size) {
        BOOST_TEST_CONTEXT(size << " zero bytes") {
            check_keccak<field_type, 9>(std::vector<std::uint8_t>(size));
        }
    }
    for (std::size_t size : {135, 136, 137, 272, 547}) {
        BOOST_TEST_CONTEXT(size << " patterned bytes") {
            std::vector<std::uint8_t> bytes(size);
            std::iota(bytes.begin(), bytes.end(), 1);
            bytes.front() |= 0x80;
            check_keccak<field_type, 9>(bytes);
        }
    }
}

BOOST_AUTO_TEST_CASE(keccak_15_columns) {
    check_keccak<field_type, 15>({'a', 'b', 'c'}, false);
    for (std::size_t size : {136, 143}) {
        std::vector<std::uint8_t> bytes(size);
        std::iota(bytes.begin(), bytes.end(), 1);
        bytes.front() |= 0x80;
        check_keccak<field_type, 15>(bytes, size == 136);
    }
}
BOOST_AUTO_TEST_SUITE_END()
