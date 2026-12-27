#define BOOST_TEST_MODULE blueprint_zkevm_signextend_bounds

#include <set>
#include <tuple>
#include <type_traits>
#include <boost/test/unit_test.hpp>
#include <nil/crypto3/algebra/curves/alt_bn128.hpp>
#include <nil/crypto3/algebra/fields/babybear/base_field.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/signextend.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/signextend.hpp>

using namespace nil::blueprint::bbf;
using namespace nil::crypto3;
using big_field_type = algebra::curves::alt_bn128_254::scalar_field_type;
using small_field_type = algebra::fields::babybear;

BOOST_AUTO_TEST_CASE(signextend_scratch_lookup_coverage) {
    using bound = std::tuple<std::string, std::size_t, std::size_t>;    // table, witness column, row
    auto local_bounds = []<typename Field>() {
        constexpr auto stage = GenerationStage::constraints;
        constexpr bool small = std::is_same_v<Field, small_field_type>;
        using row_type = std::conditional_t<small, zkevm_small_field::state_vars<Field, stage>,
                                            zkevm_big_field::state_vars<Field, stage>>;
        using state_type = std::conditional_t<small, zkevm_small_field::zkevm_state_vars<Field>,
                                              zkevm_big_field::zkevm_state_vars<Field>>;
        using opcode = std::conditional_t<small, zkevm_small_field::zkevm_signextend_bbf<Field, stage>,
                                          zkevm_big_field::zkevm_signextend_bbf<Field, stage>>;
        using var = zk::snark::plonk_variable<typename Field::value_type>;
        zk::snark::plonk_assignment_table<Field> assignment(55, 0, 0, 0);
        context<Field, stage> ctx(assignment.get_description(), 3);
        std::vector<row_type> states(4);
        for (std::size_t r = 0; r < 3; ++r) {
            auto cell = [&](std::size_t col) { return var(col, r, false, var::column_type::witness); };
            auto &state = states[r + 1];
            state.call_id = cell(48);
            state.pc = cell(49);
            if constexpr (small)
                state.gas = cell(50);
            else {
                state.gas_hi = cell(54);
                state.gas_lo = cell(50);
            }
            state.stack_size = cell(51);
            state.memory_size = cell(52);
            state.rw_counter = cell(53);
        }
        opcode circuit(ctx, state_type(states, 2));
        std::multiset<bound> bounds;
        for (const auto &[rows, entries] : ctx.get_lookup_constraints()) {
            for (const auto &[table, inputs] : entries) {
                if (table == "zkevm_rw" || table == "zkevm_rw_256")
                    continue;
                BOOST_REQUIRE_EQUAL(inputs.size(), 1);
                BOOST_REQUIRE(zk::snark::expression_is_variable_visitor<var>::is_var(inputs.front()));
                const auto &term = boost::get<zk::snark::term<var>>(inputs.front().get_expr());
                const auto &variable = term.get_vars().front();
                BOOST_REQUIRE(variable.relative && variable.type == var::column_type::witness);
                for (auto row : rows)
                    bounds.emplace(table, variable.index, row + variable.rotation);
            }
        }
        return bounds;
    };
    const std::multiset<bound> expected_small {{"chunk_16_bits/full", 16, 1},
                                               {"byte_range_table/full", 20, 1},
                                               {"byte_range_table/full", 22, 1},
                                               {"byte_range_table/full", 26, 1}};
    BOOST_CHECK(local_bounds.template operator()<small_field_type>() == expected_small);
    BOOST_CHECK(local_bounds.template operator()<big_field_type>().empty());
}
