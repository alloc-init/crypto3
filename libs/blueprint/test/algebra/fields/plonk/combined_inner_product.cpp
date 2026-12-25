//---------------------------------------------------------------------------//
// Copyright (c) 2021-2022 Mikhail Komarov <nemo@nil.foundation>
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

#define BOOST_TEST_MODULE blueprint_plonk_combined_inner_product_test

#include <array>
#include <cstdint>
#include <numeric>
#include <vector>

#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/curves/pallas.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/pallas.hpp>
#include <nil/crypto3/hash/keccak.hpp>
#include <nil/blueprint/components/algebra/fields/plonk/combined_inner_product.hpp>

#include "../../../test_plonk_component.hpp"

namespace {
    using namespace nil;
    using field = crypto3::algebra::curves::pallas::base_field_type;
    using value = field::value_type;
    using hash = crypto3::hashes::keccak_1600<256>;

    template<std::size_t K, std::size_t Width, typename Layout = blueprint::witness_layout::fixed<10>>
    void check_inner_product(value xi, value r) {
        using component = blueprint::components::plonk_combined_inner_product<field, K, Layout>;
        using var = typename component::var;
        std::array<std::uint32_t, Width> wires;
        std::iota(wires.rbegin(), wires.rend(), 0);
        component instance(wires, {0}, {});
        const auto selectors = component::get_gate_manifest(Width).get_gates_amount();
        crypto3::zk::snark::plonk_table_description<field> desc(Width, 1, 1, selectors);

        typename component::input_type input;
        std::vector<value> public_input;
        auto bind = [&](value v) {
            public_input.push_back(v);
            return var(0, public_input.size() - 1, false, var::column_type::public_input);
        };
        input.xi = bind(xi);
        input.r = bind(r);
        value expected = 0, power = 1;
        for (std::size_t i = 0; i < K; ++i) {
            const value a = i + 1, b = 2 * i * i + 3;
            input.f_zeta1[i] = bind(a);
            input.f_zeta2[i] = bind(b);
            expected += power * (a + r * b);
            power *= xi;
        }

        const auto check = [expected](auto &table, const auto &result) {
            BOOST_REQUIRE_EQUAL(var_value(table, result.output), expected);
        };
        crypto3::test_component<component, field, hash, 2>(instance, desc, public_input, check, input);

        if constexpr (K == 11) {
            const crypto3::plonk_test_custom_assigner<component, field> alter_output(
                [](const auto &part, auto &table, const auto &args, auto row) {
                    auto result = blueprint::components::generate_assignments(part, table, args, row);
                    table.witness(result.output.index, result.output.rotation) += 1;
                    return result;
                });
            crypto3::test_component_to_fail_custom_assignments<component, field, hash, 2>(
                instance, desc, public_input,
                [expected](auto &table, const auto &result) {
                    BOOST_REQUIRE_EQUAL(var_value(table, result.output), expected + 1);
                },
                alter_output, input);
        }
    }
}    // namespace

BOOST_AUTO_TEST_CASE(blueprint_plonk_combined_inner_product) {
    check_inner_product<1, 10>(0, 7);
    check_inner_product<8, 10>(5, 0);
    check_inner_product<11, 15>(3, 7);
    check_inner_product<50, 18, nil::blueprint::witness_layout::flexible>(-value(11), 9);
}
