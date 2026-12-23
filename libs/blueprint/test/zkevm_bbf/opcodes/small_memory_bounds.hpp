#pragma once

#include <boost/test/unit_test.hpp>
#include <nil/blueprint/zkevm_bbf/input_generators/basic_evm.hpp>
#include <nil/crypto3/algebra/fields/babybear/base_field.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/word_size.hpp>

#include <numeric>
#include <nil/blueprint/zkevm_bbf/small_field/tables/rw_8.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/rw_256.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/mstore8.hpp>

BOOST_AUTO_TEST_CASE(small_memory_word_count_crosses_u16) {
    using namespace nil::blueprint::bbf;
    namespace snark = nil::crypto3::zk::snark;
    using field = nil::crypto3::algebra::fields::babybear;
    using var = snark::plonk_variable<field::value_type>;
    constexpr auto check = GenerationStage::constraints, assign = GenerationStage::assignment;
    context<field, check> circuit(snark::plonk_table_description<field>(5, 0, 0, 0), 1);
    using poly = snark::plonk_constraint<field>;
    const poly input(var(3, 0, false, var::column_type::witness)),
        expected(var(4, 0, false, var::column_type::witness));
    zkevm_small_field::word_size<field, check> gate(circuit, input);
    circuit.constrain(gate.size - expected, "rounded memory words");
    const auto polys = circuit.get_constraints();
    const auto lookups = circuit.get_lookup_constraints();
    auto holds = [&](const auto &witness) {
        for (const auto &[rows, group] : polys)
            for (const auto row : rows)
                for (const auto &[eq, name] : group)
                    if (!eq.evaluate(row, witness).is_zero())
                        return false;
        for (const auto &[rows, group] : lookups)
            for (const auto row : rows)
                for (const auto &[name, tuple] : group) {
                    BOOST_REQUIRE(name == "chunk_16_bits/full" && tuple.size() == 1);
                    if (tuple[0].evaluate(row, witness).to_integral() > 65535)
                        return false;
                }
        return true;
    };
    for (auto bytes :
         {0u, 32u * 65535u, 32u * 65535u + 1, 1u << 21, (1u << 21) + 1, (1u << 22) - 1, 1u << 22, (1u << 30) - 1}) {
        snark::plonk_assignment_table<field> witness(5, 0, 0, 0);
        context<field, assign> ctx(witness, 1);
        witness.witness(3, 0) = bytes;
        witness.witness(4, 0) = (bytes + 31) / 32;
        zkevm_small_field::word_size<field, assign> value(ctx, witness.witness(3, 0));
        BOOST_CHECK_EQUAL(value.size, field::value_type((bytes + 31) / 32));
        for (unsigned col = 0; col < 3; ++col)
            BOOST_CHECK_LE(witness.witness(col, 0).to_integral(), 65535);
        BOOST_CHECK(holds(witness));
        // A field-valued rounded quotient must still be a bounded integer.
        witness.witness(2, 0) += 1;
        witness.witness(4, 0) -= field::value_type(32).inversed();
        BOOST_CHECK(!holds(witness));
    }
}

BOOST_AUTO_TEST_CASE(small_mstore8_expands_to_four_mib) {
    using namespace nil::blueprint;
    using namespace nil::blueprint::bbf;
    namespace snark = nil::crypto3::zk::snark;
    namespace small = nil::blueprint::bbf::zkevm_small_field;
    using field = nil::crypto3::algebra::fields::babybear;
    using value = field::value_type;
    using var = snark::plonk_variable<value>;
    constexpr auto check = GenerationStage::constraints, assign = GenerationStage::assignment;
    constexpr std::size_t gas = 40000000, counter = 9, op = 0x53;
    for (const std::size_t end : {32u * 65535u + 1, 1u << 22}) {
        snark::plonk_assignment_table<field> assignment(56, 0, 0, 0);
        context<field, assign> witness(assignment, 3);
        std::vector<std::size_t> columns(48);
        std::iota(columns.begin(), columns.end(), 0);
        auto scratch = witness.subcontext(columns, 0, 2);
        zkevm_state current(1, 0, 0, op, 2, 0, gas, counter);
        current.load_stack({zkevm_word_type(0x1234), zkevm_word_type(end - 1)}, 2);
        small::zkevm_mstore8_bbf<field, assign> advice(scratch, current);
        const auto words = (end + 31) / 32;
        const auto cost = 3 + 3 * words + words * words / 512;
        std::vector<small::state_vars<field, check>> states(4);
        for (std::size_t r = 0; r < 3; ++r) {
            auto cell = [&](unsigned col, std::size_t n) {
                assignment.witness(col, r) = n;
                return var(col, r, false, var::column_type::witness);
            };
            const bool next = r == 2;
            states[r + 1] = {cell(48, 1),
                             cell(49, 1),
                             cell(50, next),
                             cell(51, next ? 0 : op),
                             cell(52, next ? gas - cost : gas),
                             cell(53, next ? 0 : 2),
                             cell(54, next ? words : 0),
                             cell(55, next ? counter + 3 : counter)};
        }
        context<field, check> constraints(assignment.get_description(), 3);
        auto gates = constraints.subcontext(columns, 0, 2);
        small::zkevm_mstore8_bbf<field, check> opcode(gates, small::zkevm_state_vars<field>(states, 2));
        const auto equations = gates.get_constraints();
        const auto lookups = gates.get_lookup_constraints();
        auto holds = [&] {
            for (const auto &[rows, group] : equations)
                for (const auto r : rows)
                    for (const auto &[eq, name] : group)
                        if (!eq.evaluate(r, assignment).is_zero())
                            return false;
            for (std::size_t r = 0; r < 2; ++r)
                for (std::size_t c = 0; c < 16; ++c)
                    if (assignment.witness(c, r).to_integral() > 65535)
                        return false;
            for (const auto &[rows, group] : lookups)
                for (const auto r : rows)
                    for (const auto &[name, tuple] : group) {
                        std::vector<value> v;
                        for (const auto &x : tuple)
                            v.push_back(x.evaluate(r, assignment));
                        if (name == "chunk_16_bits/full" || name == "byte_range_table/full") {
                            if (v.at(0).to_integral() > (name == "chunk_16_bits/full" ? 65535 : 255))
                                return false;
                        } else if (name == "zkevm_rw_8") {
                            if (v != std::vector<value> {std::size_t(rw_operation_type::memory), 1, end - 1,
                                                         counter + 2, 1, 0x34})
                                return false;
                        } else {
                            BOOST_REQUIRE(name == "zkevm_rw_256" && v.size() == 21);
                            const bool offset = v[2] == 1;
                            std::vector<value> expected {std::size_t(rw_operation_type::stack), 1, offset,
                                                         offset ? counter : counter + 1, 0};
                            for (auto chunk : w_to_16(zkevm_word_type(offset ? end - 1 : 0x1234)))
                                expected.push_back(chunk);
                            if (v != expected)
                                return false;
                        }
                    }
            return true;
        };
        BOOST_REQUIRE(holds());
        assignment.witness(54, 2) -= 65536;
        BOOST_CHECK(!holds());
        assignment.witness(54, 2) += 65536;
        assignment.witness(17, 0) += 1;    // offset high-limb complement
        BOOST_CHECK(!holds());
    }
}
