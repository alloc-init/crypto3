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

#define BOOST_TEST_MODULE blueprint_plonk_copy_test

#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/curves/pallas.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/pallas.hpp>

#include "debugtt_test_fixture.hpp"

BOOST_GLOBAL_FIXTURE(zkEVMGlobalFixture);

class zkEVMCopyTestFixture : public zkEVMDebugTTTestFixture {
protected:
    void check_copy(const std::string &path, const l1_size_restrictions &limits) {
        setup(path);
        test_big_copy_circuit<algebra::curves::pallas::base_field_type>(load_circuit_inputs(path), limits);
    }
};

BOOST_FIXTURE_TEST_SUITE(zkevm_bbf_copy, zkEVMCopyTestFixture)

BOOST_AUTO_TEST_CASE(minimal_math) {
    check_copy("minimal_math.json", {.max_keccak_blocks = 3, .max_bytecode = 300, .max_rw = 1000, .max_copy = 100});
}

BOOST_AUTO_TEST_CASE(try_catch) {
    check_copy("try_catch.json", {.max_keccak_blocks = 50, .max_bytecode = 5000, .max_rw = 8000, .max_copy = 1500});
}

BOOST_AUTO_TEST_CASE(try_catch2) {
    check_copy("try_catch2.json", {.max_keccak_blocks = 50, .max_bytecode = 5000, .max_rw = 8000, .max_copy = 1500});
}

BOOST_AUTO_TEST_CASE(try_catch_cold) {
    check_copy("try_catch_cold.json",
               {.max_keccak_blocks = 50, .max_bytecode = 6000, .max_rw = 8000, .max_copy = 1500});
}

BOOST_AUTO_TEST_CASE(keccak) {
    check_copy("keccak.json", {.max_keccak_blocks = 10, .max_bytecode = 3000, .max_rw = 5000, .max_copy = 1000});
}

BOOST_AUTO_TEST_SUITE_END()
