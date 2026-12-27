#define BOOST_TEST_MODULE blueprint_zkevm_arithmetic_bounds

#include <boost/test/unit_test.hpp>
#include <nil/crypto3/algebra/curves/alt_bn128.hpp>
#include <nil/crypto3/algebra/fields/babybear/base_field.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/addmod.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/div_mod.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/sdiv_smod.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/mulmod.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/shl.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/shr.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/iszero.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/iszero.hpp>

using namespace nil::blueprint;
using namespace nil::blueprint::bbf;

namespace {
    using field = nil::crypto3::algebra::curves::alt_bn128_254::scalar_field_type;
    using location = std::pair<std::size_t, std::size_t>;

    void check_packed_gate(zkevm_big_field::opcode_abstract<field> &opcode, zkevm_opcode op,
                           const std::vector<zkevm_word_type> &stack, std::initializer_list<location> cells) {
        using value = field::value_type;
        using var = nil::crypto3::zk::snark::plonk_variable<value>;
        using row = zkevm_big_field::state_vars<field, GenerationStage::constraints>;
        const auto rows = opcode.rows_amount();
        nil::crypto3::zk::snark::plonk_assignment_table<field> assignment(55, 0, 0, 0);
        context<field, GenerationStage::assignment> assignment_context(assignment, rows + 1);
        const auto rule = get_opcode_exception_rule(opcode_to_number(op));
        zkevm_state state(1, 0, 1, opcode_to_number(op), stack.size(), 0, 80, 11);
        state.load_stack(stack, stack.size());
        opcode.fill_context(assignment_context, state);
        std::vector<row> states(rows + 2);
        for (std::size_t i = 0; i <= rows; ++i) {
            const bool next = i == rows;
            auto cell = [&](std::size_t col, std::size_t number) {
                assignment.witness(col, i) = number;
                return var(col, i, false, var::column_type::witness);
            };
            auto &step = states[i + 1];
            step.call_id = cell(48, 1);
            step.pc = cell(49, next ? 2 : 1);
            step.gas_hi = cell(50, 0);
            step.gas_lo = cell(51, next ? 80 - rule.static_gas : 80);
            step.stack_size = cell(52, next ? 1 : stack.size());
            step.memory_size = cell(53, 0);
            step.rw_counter = cell(54, next ? 12 + stack.size() : 11);
        }
        context<field, GenerationStage::constraints> ctx(assignment.get_description(), rows + 1);
        opcode.fill_context(ctx, zkevm_big_field::zkevm_state_vars<field>(states, rows));
        const auto constraints = ctx.get_constraints();
        const auto lookup_constraints = ctx.get_lookup_constraints();
        const auto satisfied = [&] {
            for (const auto &[selectors, equations] : constraints)
                for (auto r : selectors)
                    for (const auto &[equation, name] : equations)
                        if (!equation.evaluate(r, assignment).is_zero())
                            return false;
            for (const auto &[selectors, lookups] : lookup_constraints) {
                for (const auto r : selectors)
                    for (const auto &[name, expressions] : lookups) {
                        if (name == "chunk_16_bits/full" &&
                            expressions.at(0).evaluate(r, assignment).to_integral() >= 65536)
                            return false;
                    }
            }
            return true;
        };
        BOOST_TEST_CONTEXT(opcode_to_string(op)) {
            BOOST_REQUIRE(satisfied());
            for (const auto &[col, r] : cells) {
                assignment.witness(col, r) += 1;
                BOOST_TEST_CONTEXT("column " << col << " row " << r) {
                    BOOST_CHECK(!satisfied());
                }
                assignment.witness(col, r) -= 1;
            }
        }
    }
}    // namespace

BOOST_AUTO_TEST_CASE(packed_logical_shift_bounds_every_partial_word) {
    const zkevm_word_type operand = (zkevm_word_type(0x9abc) << 192) | 0x12345678;
    zkevm_big_field::zkevm_shl_operation<field> shl;
    zkevm_big_field::zkevm_shr_operation<field> shr;
    check_packed_gate(shl, zkevm_opcode::SHL, {operand, 19}, {{32, 1}, {16, 1}, {0, 2}, {0, 1}, {33, 1}, {51, 3}});
    check_packed_gate(shr, zkevm_opcode::SHR, {operand, 19}, {{32, 1}, {16, 1}, {0, 2}, {0, 1}, {33, 1}, {51, 4}});
}

BOOST_AUTO_TEST_CASE(packed_division_authenticates_the_integer_relation) {
    const zkevm_word_type mask = ~zkevm_word_type(0), top = zkevm_word_type(1) << 255;
    const zkevm_word_type divisor = (zkevm_word_type(1) << 117) + 35;
    for (bool is_div : {true, false}) {
        zkevm_big_field::zkevm_div_mod_operation<field> unsigned_op(is_div);
        const auto u = is_div ? zkevm_opcode::DIV : zkevm_opcode::MOD;
        // Both input words, quotient, remainder, first and last carry chunks, zero flag, difference and output.
        check_packed_gate(unsigned_op, u, {divisor, mask},
                          {{0, 0}, {16, 0}, {0, 1}, {16, 1}, {0, 2}, {14, 2}, {36, 2}, {0, 3}, {16, 3}});
        check_packed_gate(unsigned_op, u, {0, mask}, {{16, 1}, {36, 2}, {16, 3}});
        zkevm_big_field::zkevm_sdiv_smod_operation<field> signed_op(is_div);
        const auto s = is_div ? zkevm_opcode::SDIV : zkevm_opcode::SMOD;
        check_packed_gate(signed_op, s, {divisor, top + 39},
                          {{0, 0}, {16, 0}, {32, 1}, {33, 1}, {0, 2}, {16, 2}, {0, 3}, {36, 3}, {16, 4}});
        check_packed_gate(signed_op, s, {mask, top}, {{0, 2}, {16, 4}});
        check_packed_gate(signed_op, s, {0, mask}, {{36, 3}, {16, 4}});
    }
}

BOOST_AUTO_TEST_CASE(packed_mulmod_checks_the_full_product_and_reduction) {
    const zkevm_word_type mask = ~zkevm_word_type(0);
    zkevm_big_field::zkevm_mulmod_operation<field> op;
    for (const zkevm_word_type &m : std::vector<zkevm_word_type> {0, 1, 17, mask - 2}) {
        // High and low halves of both products, quotient, modulus, remainder, carries, strict upper bound.
        check_packed_gate(op, zkevm_opcode::MULMOD, {m, mask - 3, mask},
                          {{0, 0},
                           {16, 0},
                           {0, 1},
                           {16, 1},
                           {34, 2},
                           {0, 3},
                           {32, 3},
                           {0, 4},
                           {16, 4},
                           {32, 4},
                           {0, 5},
                           {34, 5},
                           {36, 5},
                           {0, 6}});
    }
}

BOOST_AUTO_TEST_CASE(packed_addmod_checks_the_257th_sum_and_quotient_bits) {
    const zkevm_word_type mask = ~zkevm_word_type(0);
    zkevm_big_field::zkevm_addmod_operation<field> op;
    for (const zkevm_word_type &m : std::vector<zkevm_word_type> {0, 1, 17, mask - 2}) {
        check_packed_gate(op, zkevm_opcode::ADDMOD, {m, mask - 3, mask},
                          {{0, 0},
                           {16, 0},
                           {0, 1},
                           {16, 1},
                           {17, 1},
                           {32, 1},
                           {0, 2},
                           {16, 2},
                           {32, 2},
                           {0, 3},
                           {19, 3},
                           {36, 3},
                           {0, 4}});
    }
}

BOOST_AUTO_TEST_CASE(iszero_has_both_indicator_and_gas_constraints) {
    auto check = []<class Field>() {
        using big = nil::crypto3::algebra::curves::alt_bn128_254::scalar_field_type;
        constexpr bool packed = std::is_same_v<Field, big>;
        constexpr auto stage = GenerationStage::constraints;
        using var = nil::crypto3::zk::snark::plonk_variable<typename Field::value_type>;
        using equation = typename generic_component<Field, stage>::TYPE;
        using state_row = std::conditional_t<packed, zkevm_big_field::state_vars<Field, stage>,
                                             zkevm_small_field::state_vars<Field, stage>>;
        using view = std::conditional_t<packed, zkevm_big_field::zkevm_state_vars<Field>,
                                        zkevm_small_field::zkevm_state_vars<Field>>;
        using gadget = std::conditional_t<packed, zkevm_big_field::zkevm_iszero_bbf<Field, stage>,
                                          zkevm_small_field::zkevm_iszero_bbf<Field, stage>>;
        nil::crypto3::zk::snark::plonk_assignment_table<Field> assignment(55, 0, 0, 0);
        context<Field, stage> ctx(assignment.get_description(), 2);
        std::vector<state_row> rows(3);
        for (std::size_t i = 0; i < 2; ++i) {
            auto cell = [&](unsigned col) { return var(col, i, false, var::column_type::witness); };
            auto &state = rows[i + 1];
            state.call_id = cell(48);
            state.pc = cell(49);
            if constexpr (packed) {
                state.gas_hi = cell(50);
                state.gas_lo = cell(51);
            } else
                state.gas = cell(51);
            state.stack_size = cell(52);
            state.memory_size = cell(53);
            state.rw_counter = cell(54);
        }
        const view state(rows, 1);
        gadget operation(ctx, state);
        const equation sum(var(32, 0, true, var::column_type::witness));
        const equation result(var(34, 0, true, var::column_type::witness));
        const auto gas = ctx.relativize(state.gas(0) - state.gas_next() - 3, 0);
        bool has_nonzero_check = false, has_gas = false;
        for (const auto &[selectors, equations] : ctx.get_constraints()) {
            for (const auto &[equation, name] : equations) {
                has_nonzero_check |= equation == result * sum;
                has_gas |= equation == gas;
            }
        }
        BOOST_CHECK(has_nonzero_check);
        BOOST_CHECK(has_gas);
    };
    check.template operator()<nil::crypto3::algebra::fields::babybear>();
    check.template operator()<nil::crypto3::algebra::curves::alt_bn128_254::scalar_field_type>();
}
