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

#define BOOST_TEST_MODULE blueprint_plonk_rw_test

#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/curves/pallas.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/pallas.hpp>

#include "debugtt_test_fixture.hpp"

BOOST_GLOBAL_FIXTURE(zkEVMGlobalFixture);

class zkEVMRWTestFixture : public zkEVMDebugTTTestFixture {
protected:
    void check_rw(const std::string &path, std::size_t max_rows) {
        l1_size_restrictions limits {};
        limits.max_rw = max_rows;
        setup(path);
        test_big_rw_circuit<algebra::curves::pallas::base_field_type>(load_circuit_inputs(path), limits);
    }
};

BOOST_FIXTURE_TEST_SUITE(zkevm_bbf_rw, zkEVMRWTestFixture)

BOOST_AUTO_TEST_CASE(minimal_math) {
    check_rw("minimal_math.json", 1000);
}

BOOST_AUTO_TEST_CASE(counter) {
    check_rw("counter.json", 3000);
}

BOOST_AUTO_TEST_CASE(call_counter) {
    check_rw("call_counter.json", 3000);
}

BOOST_AUTO_TEST_CASE(keccak) {
    check_rw("keccak.json", 5000);
}

BOOST_AUTO_TEST_CASE(call_keccak) {
    check_rw("call_keccak.json", 5000);
}

BOOST_AUTO_TEST_CASE(delegatecall_counter) {
    check_rw("delegatecall.json", 4000);
}

BOOST_AUTO_TEST_CASE(cold_sstore) {
    check_rw("cold_sstore.json", 3000);
}

BOOST_AUTO_TEST_CASE(try_catch) {
    check_rw("try_catch.json", 8000);
}

BOOST_AUTO_TEST_CASE(try_catch2) {
    check_rw("try_catch2.json", 8000);
}

BOOST_AUTO_TEST_CASE(try_catch_cold) {
    check_rw("try_catch_cold.json", 8000);
}

BOOST_AUTO_TEST_SUITE_END()
