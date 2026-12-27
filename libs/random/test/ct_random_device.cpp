//---------------------------------------------------------------------------//
// Copyright (c) 2024 Mikhail Komarov <nemo@allocin.it>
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

#define BOOST_TEST_MODULE ct_random_engine_test

#include <cstdint>
#include <stdexcept>

#include <boost/test/unit_test.hpp>

#include <nil/crypto3/random/ct_random_device.hpp>

using namespace nil::crypto3::random;

BOOST_AUTO_TEST_CASE(compile_time_lcg_sequence) {
    using lcg = ct_lcg<std::uint64_t, 1664525, 1013904223, 1ull << 32>;
    static_assert(lcg::min() == 0 && lcg::max() == 0xffffffffu);
    static_assert(lcg::value(12345, 0) == 12345);
    static_assert(lcg::value(12345) == 87628868);
    static_assert(lcg::value(12345, 3) == 2332836374u);

    // Keep the period small so regressions in the step count fail quickly.
    ct_lcg<unsigned, 5, 1, 16> engine(3);
    BOOST_CHECK_EQUAL(engine(), 0u);
    BOOST_CHECK_EQUAL(engine(), 1u);
    BOOST_CHECK_EQUAL(engine(), 6u);
}

BOOST_AUTO_TEST_CASE(compile_time_distribution_bounds) {
    constexpr ct_uniform_int_distribution<unsigned> distribution(4, 6);
    static_assert(distribution.min() == 4 && distribution.max() == 6);
    for (unsigned sample = 0; sample <= 3; ++sample) {
        auto source = [sample] { return sample; };
        BOOST_CHECK_EQUAL(distribution(source), 4 + sample % 3);
        BOOST_CHECK_EQUAL(ct_uniform_int_distribution<unsigned>(8, 8)(source), 8u);
    }
    BOOST_CHECK_THROW((ct_uniform_int_distribution<unsigned>(7, 6)), std::invalid_argument);
}
