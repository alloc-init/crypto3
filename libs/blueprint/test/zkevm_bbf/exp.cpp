//---------------------------------------------------------------------------//
// Copyright (c) 2024 Elena Tatuzova <e.tatuzova@nil.foundation>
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

#define BOOST_TEST_MODULE blueprint_plonk_exp_test

#include <array>
#include <cstddef>

#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/curves/alt_bn128.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/alt_bn128.hpp>
#include <nil/blueprint/bbf/circuit_builder.hpp>
#include <nil/blueprint/zkevm_bbf/types/zkevm_word.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/circuits/exp.hpp>

using namespace nil::blueprint;
using namespace nil::blueprint::bbf;

BOOST_AUTO_TEST_CASE(exponentiation_publishes_the_256_bit_results) {
    using field_type = nil::crypto3::algebra::curves::alt_bn128_254::scalar_field_type;
    using component_type = zkevm_big_field::exponentiation<field_type, GenerationStage::assignment>;

    struct power {
        zkevm_word_type base, exponent, result;
    };
    const std::array<power, 4> cases {{
        {2, 2566798231683721, 0},
        {3, 3, 27},
        {0xa00e9bd49962d7b217963a3daed6f4591c2bdbd41562d5f1446dc932ac9e1975_cppui_modular256,
         0xacab9c07aa7d08b7652965f01307cf5a3ed09cbf08325c10af9d2029e918ac7d_cppui_modular256,
         0x22fcc8f007a53fb4d231a691075afd85980214380e16a5994ff90de783c28b85_cppui_modular256},
        {2, 256, 0},
    }};
    component_type::input_type input;
    for (const auto &test : cases) {
        input.emplace_back(test.base, test.exponent);
    }

    circuit_builder<field_type, zkevm_big_field::exponentiation, std::size_t, std::size_t> builder(1501,
                                                                                                   cases.size() + 1);
    auto [assignment, component, description] = builder.assign(input);
    BOOST_REQUIRE(builder.is_satisfied(assignment, {.thread_pool_size = 2}));

    const auto &table = builder.get_circuit().get_reserved_dynamic_tables().at("zkevm_exp")->lookup_table;
    const auto &columns = table.lookup_options.at(0);
    BOOST_REQUIRE_EQUAL(columns.size(), 7u);
    for (std::size_t i = 0; i < cases.size(); ++i) {
        const auto row = component.start_row + i;
        const auto read_word = [&](std::size_t high_column) -> zkevm_word_type {
            const auto high = assignment.witness(columns[high_column].index, row).to_integral();
            const auto low = assignment.witness(columns[high_column + 1].index, row).to_integral();
            return (zkevm_word_type(high) << 128) | zkevm_word_type(low);
        };
        BOOST_TEST_CONTEXT("exponentiation " << i) {
            BOOST_CHECK(assignment.selector(table.tag_index, row) == 1);
            BOOST_CHECK(assignment.witness(columns[0].index, row) == 1);
            BOOST_CHECK_EQUAL(read_word(1), cases[i].base);
            BOOST_CHECK_EQUAL(read_word(3), cases[i].exponent);
            BOOST_CHECK_EQUAL(read_word(5), cases[i].result);
        }
    }

    assignment.witness(columns[6].index, component.start_row + 1) += 1;
    BOOST_CHECK(!builder.is_satisfied(assignment, {.thread_pool_size = 2}));
}
