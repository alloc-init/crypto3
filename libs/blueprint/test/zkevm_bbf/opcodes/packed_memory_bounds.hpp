#pragma once

#include <boost/test/unit_test.hpp>
#include <nil/crypto3/algebra/curves/alt_bn128.hpp>
#include <nil/blueprint/zkevm_bbf/opcodes/memory_access.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/subcomponents/memory_cost.hpp>

BOOST_AUTO_TEST_CASE(packed_byte_max_and_memory_cost) {
    using namespace nil::blueprint::bbf;
    namespace snark = nil::crypto3::zk::snark;
    using field = nil::crypto3::algebra::curves::alt_bn128_254::scalar_field_type;
    using value = field::value_type;
    using var = snark::plonk_variable<value>;
    using polynomial = snark::plonk_constraint<field>;
    constexpr auto assign = GenerationStage::assignment, check = GenerationStage::constraints;
    snark::plonk_table_description<field> desc(16, 0, 0, 0);
    context<field, check> circuit(desc, 1);
    const auto input = [](std::size_t column) { return polynomial(var(column, 0, false, var::column_type::witness)); };
    zkevm_common::constrain_bounded_memory_max(circuit, input(12), input(13), input(14), input(15), 0, 0);
    auto cost_gates = circuit.subcontext({6, 7, 8, 9, 10, 11}, 0, 1);
    zkevm_big_field::memory_cost<field, check> cost(cost_gates, input(14));
    const auto polys = circuit.get_constraints();
    const auto lookups = circuit.get_lookup_constraints();
    auto equations_hold = [&](const auto &assignment) {
        for (const auto &[rows, group] : polys)
            for (const auto r : rows)
                for (const auto &[poly, name] : group)
                    if (!poly.evaluate(r, assignment).is_zero())
                        return false;
        return true;
    };
    auto holds = [&](const auto &assignment) {
        if (!equations_hold(assignment))
            return false;
        for (const auto &[rows, group] : lookups)
            for (const auto r : rows) {
                for (const auto &[table, tuple] : group) {
                    BOOST_REQUIRE_EQUAL(table, "chunk_16_bits/full");
                    BOOST_REQUIRE_EQUAL(tuple.size(), 1);
                    if (tuple[0].evaluate(r, assignment).to_integral() > 0xffff)
                        return false;
                }
            }
        return true;
    };
    auto make = [&](std::uint64_t before, std::uint64_t end) {
        snark::plonk_assignment_table<field> assignment(16, 0, 0, 0);
        context<field, assign> ctx(assignment, 1);
        const auto after = std::max(before, end);
        auto &old = assignment.witness(12, 0) = before;
        auto &finish = assignment.witness(13, 0) = end;
        auto &size = assignment.witness(14, 0) = after;
        auto &grows = assignment.witness(15, 0) = end > before;
        zkevm_common::constrain_bounded_memory_max(ctx, old, finish, size, grows, 0, 0);
        auto cost_ctx = ctx.subcontext({6, 7, 8, 9, 10, 11}, 0, 1);
        zkevm_big_field::memory_cost<field, assign> cost(cost_ctx, size);
        const auto words = (after + 31) / 32;
        BOOST_CHECK_EQUAL(cost.word_size, value(words));
        BOOST_CHECK_EQUAL(cost.cost, value(3 * words + words * words / 512));
        return assignment;
    };
    for (auto bytes : {0u, 1u, 31u, 32u, 33u, 735u, 736u, 65535u, 65536u, UINT32_MAX}) {
        BOOST_CHECK(holds(make(0, bytes)));
        BOOST_CHECK(holds(make(bytes, 0)));
        BOOST_CHECK(holds(make(bytes, bytes)));
    }
    BOOST_CHECK_THROW(make(0, std::uint64_t(UINT32_MAX) + 1), std::length_error);
    auto forged = make(32, 32);
    forged.witness(13, 0) = 96;
    forged.witness(2, 0) = 96;
    forged.witness(4, 0) = value(32) - value(96);
    BOOST_REQUIRE(equations_hold(forged));
    BOOST_CHECK(!holds(forged));
    forged = make(64, 64);
    forged.witness(15, 0) = 1;
    forged.witness(4, 0) = -value(1);
    BOOST_REQUIRE(equations_hold(forged));
    BOOST_CHECK(!holds(forged));
    // Changing the quotient and compensating in the remainder preserves the old field equation.
    forged = make(0, 736);
    forged.witness(10, 0) -= 1;
    forged.witness(11, 0) += 512;
    BOOST_REQUIRE(equations_hold(forged));
    BOOST_CHECK(!holds(forged));
    forged = make(0, 736);
    forged.witness(10, 0) += value(512).inversed();
    forged.witness(11, 0) -= 1;
    BOOST_REQUIRE(equations_hold(forged));
    BOOST_CHECK(!holds(forged));
    forged = make(0, 736);
    forged.witness(7, 0) -= 1;
    forged.witness(8, 0) += 32;
    forged.witness(9, 0) = 22;
    forged.witness(10, 0) = 66;
    forged.witness(11, 0) = 484;
    BOOST_REQUIRE(equations_hold(forged));
    BOOST_CHECK(!holds(forged));
}
