//---------------------------------------------------------------------------//
// Copyright (c) 2023 Dmitrii Tabalin <d.tabalin@nil.foundation>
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

#define BOOST_TEST_MODULE plonk_sha256_sha_table_generators_base7_test

#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/curves/pallas.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/pallas.hpp>

#include <nil/blueprint/components/hashes/sha2/plonk/detail/split_functions.hpp>
#include <nil/blueprint/components/hashes/sha2/plonk/detail/sha_table_generators.hpp>

#include <unordered_set>

using namespace nil;

BOOST_AUTO_TEST_SUITE(blueprint_plonk_test_suite)

BOOST_AUTO_TEST_CASE(blueprint_plonk_sha256_reverse_base7_generation) {
    using field_type = crypto3::algebra::curves::pallas::base_field_type;
    using integral_type = field_type::integral_type;
    using table_type = std::unordered_set<std::pair<integral_type, integral_type>,
                                          blueprint::components::detail::SumHash<field_type, 15>>;
    table_type actual;
    std::mutex guard;
    blueprint::components::detail::base7_reverse_table_worker<field_type>(actual, 0x916de3a7, 0x916de3a8, 32, guard);

    // Low to high bytes of SHA-256 large Sigma1 for input 0x916de3a7.
    // Each sparse digit counts the contributing set bits before XOR.
    const table_type expected = {
        {0xfa, 0x27cdec},
        {0x49, 0x1b8559},
        {0x46, 0x1f1aeb},
        {0x5c, 0x1b8ee8},
    };
    BOOST_CHECK_EQUAL(actual.size(), expected.size());
    for (const auto &row : expected) {
        BOOST_CHECK_MESSAGE(actual.count(row) == 1, "Missing row " << row.first << ", " << row.second);
    }
}

BOOST_AUTO_TEST_SUITE_END()
