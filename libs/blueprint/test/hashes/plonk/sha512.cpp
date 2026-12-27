//---------------------------------------------------------------------------//
// Copyright (c) 2021-2022 Mikhail Komarov <nemo@nil.foundation>
// Copyright (c) 2021-2022 Nikita Kaskov <nbering@nil.foundation>
// Copyright (c) 2022 Alisa Cherniaeva <a.cherniaeva@nil.foundation>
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

#define BOOST_TEST_MODULE plonk_sha512_test

#include <array>
#include <cstdint>
#include <vector>

#include <boost/multiprecision/cpp_int.hpp>
#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/curves/pallas.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/pallas.hpp>

#include <nil/crypto3/hash/keccak.hpp>
#include <nil/crypto3/hash/sha2.hpp>

#include <nil/crypto3/zk/snark/arithmetization/plonk/params.hpp>

#include <nil/blueprint/blueprint/plonk/circuit.hpp>
#include <nil/blueprint/blueprint/plonk/assignment.hpp>
#include <nil/blueprint/components/hashes/sha2/plonk/sha512.hpp>

#include <nil/crypto3/algebra/curves/ed25519.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/ed25519.hpp>

#include "../../test_plonk_component.hpp"

using namespace nil;
using namespace nil::crypto3;
using namespace nil::crypto3::accumulators;

template<typename BlueprintFieldType, bool Stretched = false>
void test_sha512(const std::vector<typename BlueprintFieldType::value_type> &public_input,
                 const hashes::sha2<512>::construction::type::state_type &expected) {
    constexpr std::size_t WitnessColumns = 9 * (Stretched ? 2 : 1);
    constexpr std::size_t PublicInputColumns = 1;
    constexpr std::size_t ConstantColumns = 1;
    constexpr std::size_t SelectorColumns = 17;
    using hash_type = nil::crypto3::hashes::keccak_1600<256>;
    constexpr std::size_t Lambda = 1;

    zk::snark::plonk_table_description<BlueprintFieldType> desc(
        WitnessColumns, PublicInputColumns, ConstantColumns, SelectorColumns);
    using ArithmetizationType = crypto3::zk::snark::plonk_constraint_system<BlueprintFieldType>;
    using AssignmentType = blueprint::assignment<ArithmetizationType>;

    using component_type = blueprint::components::sha512<ArithmetizationType>;

    using var = crypto3::zk::snark::plonk_variable<typename BlueprintFieldType::value_type>;

    std::array<var, 4> e_R_x = {
        var(0, 0, false, var::column_type::public_input), var(0, 1, false, var::column_type::public_input),
        var(0, 2, false, var::column_type::public_input), var(0, 3, false, var::column_type::public_input)};
    std::array<var, 4> e_R_y = {
        var(0, 4, false, var::column_type::public_input), var(0, 5, false, var::column_type::public_input),
        var(0, 6, false, var::column_type::public_input), var(0, 7, false, var::column_type::public_input)};
    std::array<var, 4> pk_x = {
        var(0, 8, false, var::column_type::public_input), var(0, 9, false, var::column_type::public_input),
        var(0, 10, false, var::column_type::public_input), var(0, 11, false, var::column_type::public_input)};
    std::array<var, 4> pk_y = {
        var(0, 12, false, var::column_type::public_input), var(0, 13, false, var::column_type::public_input),
        var(0, 14, false, var::column_type::public_input), var(0, 15, false, var::column_type::public_input)};
    std::array<var, 4> M = {
        var(0, 16, false, var::column_type::public_input), var(0, 17, false, var::column_type::public_input),
        var(0, 18, false, var::column_type::public_input), var(0, 19, false, var::column_type::public_input)};
    typename component_type::input_type instance_input = {{e_R_x, e_R_y}, {pk_x, pk_y}, M};

    auto result_check = [&expected](AssignmentType &assignment, typename component_type::result_type &result) {
        for (std::size_t i = 0; i < expected.size(); ++i) {
            BOOST_TEST_CONTEXT("word " << i << ", stretched " << Stretched) {
                BOOST_CHECK_EQUAL(var_value(assignment, result.output_state[i]),
                                  typename BlueprintFieldType::value_type(expected[i]));
            }
        }
    };

    component_type component_instance({0, 1, 2, 3, 4, 5, 6, 7, 8}, {0}, {});

    if constexpr (Stretched) {
        using stretched_component_type = blueprint::components::component_stretcher<BlueprintFieldType, component_type>;

        stretched_component_type stretched_instance(component_instance, WitnessColumns / 2, WitnessColumns);

        crypto3::test_component<stretched_component_type, BlueprintFieldType, hash_type, Lambda>(
            stretched_instance, desc, public_input, result_check, instance_input);
    } else {
        crypto3::test_component<component_type, BlueprintFieldType, hash_type, Lambda>(
            component_instance, desc, public_input, result_check, instance_input);
    }
}

BOOST_AUTO_TEST_SUITE(blueprint_plonk_test_suite)

template<bool Stretched>
void check_sha512_layout() {
    using curve_type = crypto3::algebra::curves::pallas;
    using BlueprintFieldType = typename curve_type::base_field_type;

    using ed25519_type = crypto3::algebra::curves::ed25519;

    ed25519_type::template g1_type<crypto3::algebra::curves::coordinates::affine>::value_type B =
        ed25519_type::template g1_type<crypto3::algebra::curves::coordinates::affine>::value_type::one();
    ed25519_type::template g1_type<crypto3::algebra::curves::coordinates::affine>::value_type R = 2 * B;
    const ed25519_type::scalar_field_type::value_type b(17);
    ed25519_type::template g1_type<crypto3::algebra::curves::coordinates::affine>::value_type T = b * R;

    ed25519_type::base_field_type::integral_type Tx = ed25519_type::base_field_type::integral_type(T.X.to_integral());
    ed25519_type::base_field_type::integral_type Ty = ed25519_type::base_field_type::integral_type(T.Y.to_integral());
    ed25519_type::base_field_type::integral_type Rx = ed25519_type::base_field_type::integral_type(R.X.to_integral());
    ed25519_type::base_field_type::integral_type Ry = ed25519_type::base_field_type::integral_type(R.Y.to_integral());
    typename ed25519_type::base_field_type::integral_type base = 1;
    typename ed25519_type::base_field_type::integral_type mask = (base << 66) - 1;
    const auto message = 0xfe310c8fdb994ae51c8a9b690fa101e91bf10f306cd1e1e71e5ce34c57143ae3_cppui_modular256;
    const auto message_mask = (0x1_cppui_modular256 << 66) - 1;
    std::vector<typename BlueprintFieldType::value_type> public_input = {Tx & mask,
                                                                         (Tx >> 66) & mask,
                                                                         (Tx >> 132) & mask,
                                                                         (Tx >> 198) & (mask >> 9),
                                                                         Ty & mask,
                                                                         (Ty >> 66) & mask,
                                                                         (Ty >> 132) & mask,
                                                                         (Ty >> 198) & (mask >> 9),
                                                                         Rx & mask,
                                                                         (Rx >> 66) & mask,
                                                                         (Rx >> 132) & mask,
                                                                         (Rx >> 198) & (mask >> 9),
                                                                         Ry & mask,
                                                                         (Ry >> 66) & mask,
                                                                         (Ry >> 132) & mask,
                                                                         (Ry >> 198) & (mask >> 9),
                                                                         message & message_mask,
                                                                         (message >> 66) & message_mask,
                                                                         (message >> 132) & message_mask,
                                                                         message >> 198};

    // The circuit concatenates four 255-bit coordinates and a 256-bit message,
    // least-significant bit first within each SHA-512 input word.
    using boost::multiprecision::cpp_int;
    constexpr unsigned message_bits = 4 * 255 + 256;
    cpp_int packed = cpp_int(1) << message_bits;    // delimiter after the last message bit
    packed |= cpp_int(message.backend().to_cpp_int()) << (4 * 255);
    packed |= cpp_int(Ry.backend().to_cpp_int()) << (3 * 255);
    packed |= cpp_int(Rx.backend().to_cpp_int()) << (2 * 255);
    packed |= cpp_int(Ty.backend().to_cpp_int()) << 255;
    packed |= cpp_int(Tx.backend().to_cpp_int());

    using sha512 = hashes::sha2<512>;
    std::array<sha512::block_type, 2> blocks {};
    for (auto &block : blocks) {
        for (auto &word : block) {
            word = static_cast<std::uint64_t>(packed & UINT64_MAX);
            packed >>= 64;
        }
    }
    blocks.back().back() = message_bits;
    sha512::construction::type reference;
    reference.process_block(blocks[0]);
    reference.process_block(blocks[1]);

    test_sha512<BlueprintFieldType, Stretched>(public_input, reference.state());
}

BOOST_AUTO_TEST_CASE(blueprint_plonk_sha512) {
    check_sha512_layout<false>();
}

BOOST_AUTO_TEST_CASE(blueprint_plonk_sha512_stretched) {
    check_sha512_layout<true>();
}

BOOST_AUTO_TEST_SUITE_END()
