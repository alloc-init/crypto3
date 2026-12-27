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

#define BOOST_TEST_MODULE plonk_keccak_padding_test

#include <algorithm>
#include <array>
#include <cstdint>
#include <map>
#include <numeric>
#include <vector>

#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/curves/pallas.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/pallas.hpp>
#include <nil/crypto3/hash/keccak.hpp>
#include <nil/blueprint/components/hashes/keccak/keccak_padding.hpp>

#include "../../test_plonk_component.hpp"

enum class padding_error { none, oversized_input, invalid_limb_byte };

template<std::size_t Witnesses>
void check_padding(std::size_t byte_count, bool range_check = true, padding_error error = padding_error::none) {
    using field_type = nil::crypto3::algebra::curves::pallas::base_field_type;
    using system_type = nil::crypto3::zk::snark::plonk_constraint_system<field_type>;
    using component_type = nil::blueprint::components::keccak_padding<system_type>;
    using hash_type = nil::crypto3::hashes::keccak_1600<256>;
    using value_type = field_type::value_type;
    using var = component_type::var;
    std::vector<std::uint8_t> bytes(byte_count);
    std::iota(bytes.begin(), bytes.end(), 1);
    if (!bytes.empty()) {
        bytes.front() |= 0x80;    // The declared bit length includes the high bit of the first word.
    }
    std::vector<value_type> words((byte_count + 7) / 8);
    const auto leading_bytes = words.size() * 8 - byte_count;
    for (std::size_t i = 0; i < byte_count; ++i) {
        auto &word = words[(leading_bytes + i) / 8];
        word = word * 256 + bytes[i];
    }

    // Padding appends 0x01 and fills to the 136-byte rate. The round sets the final 0x80 bit.
    bytes.push_back(1);
    bytes.resize(((bytes.size() + 135) / 136) * 136, 0);
    const auto check_result = [&bytes](auto &assignment, auto &result) {
        BOOST_REQUIRE_EQUAL(result.padded_message.size(), bytes.size() / 8);
        for (std::size_t i = 0; i < result.padded_message.size(); ++i) {
            std::uint64_t expected = 0;
            for (std::size_t j = 0; j < 8; ++j) {
                expected = (expected << 8) | bytes[8 * i + j];
            }
            BOOST_TEST_CONTEXT("padded word " << i) {
                BOOST_CHECK_EQUAL(var_value(assignment, result.padded_message[i]), value_type(expected));
            }
        }
    };
    component_type::input_type input;
    for (std::size_t i = 0; i < words.size(); ++i) {
        input.message.emplace_back(0, i, false, var::column_type::public_input);
    }
    std::array<std::uint32_t, Witnesses> witnesses;
    std::iota(witnesses.begin(), witnesses.end(), 0);
    const std::array<std::uint32_t, 1> column = {0};
    const auto bits = byte_count * 8;
    const std::size_t permutation_limit = 7;
    component_type component(witnesses, column, column, words.size(), bits, range_check, permutation_limit);
    // Column zero holds the delimiter. The lookup packer uses three more columns.
    nil::crypto3::zk::snark::plonk_table_description<field_type> desc(Witnesses, 1, 4, 20);
    using connectedness_type = nil::blueprint::connectedness_check_type::type;
    auto connectedness = connectedness_type::STRONG;
    if (byte_count % 8 == 0) {
        // Aligned words are copied independently. A full rate block adds a constant-only padding block.
        // Check the source of every output directly, including the delimiter and trailing zeros.
        nil::blueprint::circuit<system_type> circuit;
        nil::blueprint::assignment<system_type> table(desc);
        for (const auto &[name, index] : component.component_lookup_tables()) {
            circuit.reserve_table(name);
        }
        constexpr std::size_t start = 3;
        const auto result = generate_circuit(component, circuit, table, input, start);
        const auto &wires = circuit.copy_constraints();
        const auto check_copy = [&wires](var a, var b) {
            nil::crypto3::zk::snark::plonk_copy_constraint<field_type> wire(a, b);
            BOOST_CHECK_MESSAGE(std::find(wires.begin(), wires.end(), wire) != wires.end(),
                                "Missing padding copy between " << a << " and " << b);
        };
        BOOST_REQUIRE_EQUAL(result.padded_message.size(), bytes.size() / 8);
        for (std::size_t i = 0; i < result.padded_message.size(); ++i) {
            const auto out = result.padded_message[i];
            if (i < words.size()) {
                const auto cell = component.full_configuration[i].copy_to.front();
                const var word(component.W(cell.column), start + cell.row, false);
                check_copy(input.message[i], word);
                if (word != out) {
                    check_copy(word, out);
                }
            } else {
                check_copy(var(0, start + (i == words.size()), false, var::column_type::constant), out);
            }
        }
        connectedness = connectedness_type::NONE;
    }
    if (error == padding_error::oversized_input) {
        words.front() += value_type(2).pow(64);
        const auto check_shape = [&bytes](auto &, auto &result) {
            BOOST_REQUIRE_EQUAL(result.padded_message.size(), bytes.size() / 8);
        };
        nil::crypto3::test_component_to_fail<component_type, field_type, hash_type, 1>(
            component, desc, words, check_shape, input, connectedness, words.size(), bits, range_check,
            permutation_limit);
    } else if (error == padding_error::invalid_limb_byte) {
        const auto &limb = component.full_configuration.at(words.size() + 1);
        const auto byte = limb.constraints.at(1).at(1);
        const std::map<std::pair<std::size_t, std::size_t>, value_type> patch = {{{byte.row, byte.column}, 256}};
        const nil::crypto3::plonk_test_custom_assigner<component_type, field_type> assigner(
            nil::crypto3::generate_patched_assignments<field_type, component_type>(patch));
        nil::crypto3::test_component_to_fail_custom_assignments<component_type, field_type, hash_type, 1>(
            component, desc, words, check_result, assigner, input, connectedness, words.size(), bits, range_check,
            permutation_limit);
    } else {
        nil::crypto3::test_component<component_type, field_type, hash_type, 1>(component, desc, words, check_result,
                                                                               input, connectedness, words.size(), bits,
                                                                               range_check, permutation_limit);
    }
}

BOOST_AUTO_TEST_SUITE(blueprint_plonk_test_suite)
BOOST_AUTO_TEST_CASE(empty_padding) {
    check_padding<9>(0);
    check_padding<15>(0, false);
}

BOOST_AUTO_TEST_CASE(padding_9_columns) {
    for (std::size_t size : {1, 7, 8, 9, 135, 136, 137, 272}) {
        BOOST_TEST_CONTEXT(size << " bytes") {
            check_padding<9>(size);
        }
    }
    check_padding<9>(16, false);
}

BOOST_AUTO_TEST_CASE(padding_15_columns) {
    check_padding<15>(7);
    check_padding<15>(16);
    check_padding<15>(137, false);
}

BOOST_AUTO_TEST_CASE(rejects_oversized_input_word) {
    check_padding<9>(16, true, padding_error::oversized_input);
    check_padding<15>(16, true, padding_error::oversized_input);
}

BOOST_AUTO_TEST_CASE(rejects_invalid_shifted_limb_byte) {
    check_padding<9>(7, true, padding_error::invalid_limb_byte);
    check_padding<15>(7, true, padding_error::invalid_limb_byte);
}
BOOST_AUTO_TEST_SUITE_END()
