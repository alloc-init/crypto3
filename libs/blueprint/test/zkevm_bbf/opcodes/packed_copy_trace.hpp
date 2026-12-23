#pragma once

#include <numeric>
#include <boost/test/unit_test.hpp>
#include <nil/blueprint/bbf/circuit_builder.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/circuits/copy.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/codecopy.hpp>
#include <nil/crypto3/algebra/curves/alt_bn128.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/opcode_tester.hpp>
#include <nil/blueprint/zkevm_bbf/input_generators/basic_input_generator.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/mcopy.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/returndatasize.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/returndatacopy.hpp>

BOOST_AUTO_TEST_CASE(packed_memory_copies_and_child_return_buffer) {
    using namespace nil::blueprint;
    using namespace nil::blueprint::bbf;
    namespace big = nil::blueprint::bbf::zkevm_big_field;
    namespace snark = nil::crypto3::zk::snark;
    using field = nil::crypto3::algebra::curves::alt_bn128_254::scalar_field_type;
    using value = field::value_type;
    using var = snark::plonk_variable<value>;
    constexpr auto check = GenerationStage::constraints, assign = GenerationStage::assignment;
    zkevm_opcode_tester program;
    // A one-byte self-call returns three bytes. The parent starts with empty calldata.
    program.push_opcode(zkevm_opcode::CALLDATASIZE);
    program.push_opcode(zkevm_opcode::ISZERO);
    program.push_opcode(zkevm_opcode::PUSH1, zkevm_word_type(10));
    program.push_opcode(zkevm_opcode::JUMPI);
    program.push_opcode(zkevm_opcode::PUSH1, zkevm_word_type(3));
    program.push_opcode(zkevm_opcode::PUSH1, zkevm_word_type(0));
    program.push_opcode(zkevm_opcode::RETURN);
    program.push_opcode(zkevm_opcode::JUMPDEST);
    program.push_opcode(zkevm_opcode::PUSH4, zkevm_word_type(0x10203040));
    program.push_opcode(zkevm_opcode::PUSH1, zkevm_word_type(0));
    program.push_opcode(zkevm_opcode::MSTORE);
    for (const auto [dst, src] : {std::pair {29, 28}, std::pair {28, 29}, std::pair {64, 60}}) {
        program.push_opcode(zkevm_opcode::PUSH1, zkevm_word_type(3));
        program.push_opcode(zkevm_opcode::PUSH1, zkevm_word_type(src));
        program.push_opcode(zkevm_opcode::PUSH1, zkevm_word_type(dst));
        program.push_opcode(zkevm_opcode::MCOPY);
    }
    program.push_opcode(zkevm_opcode::PUSH1, zkevm_word_type(0));
    program.push_opcode(zkevm_opcode::PUSH32, ~zkevm_word_type(0));
    program.push_opcode(zkevm_opcode::PUSH32, ~zkevm_word_type(1));
    program.push_opcode(zkevm_opcode::MCOPY);
    program.push_opcode(zkevm_opcode::RETURNDATASIZE);
    for (auto v : {0, 0, 1, 0, 0})
        program.push_opcode(zkevm_opcode::PUSH1, zkevm_word_type(v));
    program.push_opcode(zkevm_opcode::ADDRESS);
    program.push_opcode(zkevm_opcode::PUSH3, zkevm_word_type(200000));
    program.push_opcode(zkevm_opcode::CALL);
    program.push_opcode(zkevm_opcode::RETURNDATASIZE);
    program.push_opcode(zkevm_opcode::PUSH1, zkevm_word_type(2));
    program.push_opcode(zkevm_opcode::PUSH1, zkevm_word_type(1));
    program.push_opcode(zkevm_opcode::PUSH1, zkevm_word_type(0));
    program.push_opcode(zkevm_opcode::RETURNDATACOPY);
    program.push_opcode(zkevm_opcode::PUSH1, zkevm_word_type(0));
    program.push_opcode(zkevm_opcode::PUSH1, zkevm_word_type(3));
    program.push_opcode(zkevm_opcode::PUSH32, ~zkevm_word_type(0));
    program.push_opcode(zkevm_opcode::RETURNDATACOPY);
    auto code_copy = [&](zkevm_word_type length, zkevm_word_type source, zkevm_word_type destination, bool full) {
        program.push_opcode(zkevm_opcode::PUSH1, length);
        program.push_opcode(full ? zkevm_opcode::PUSH32 : zkevm_opcode::PUSH2, source);
        program.push_opcode(full ? zkevm_opcode::PUSH32 : zkevm_opcode::PUSH1, destination);
        program.push_opcode(zkevm_opcode::CODECOPY);
    };
    code_copy(2, 0, 0, false);
    code_copy(2, ~zkevm_word_type(0), 5, true);
    code_copy(0, ~zkevm_word_type(0), ~zkevm_word_type(0), true);
    // Eight bytes encode this last copy, followed by STOP and the final data byte.
    code_copy(3, program.get_bytecode().size() + 9, 8, false);
    program.push_opcode(zkevm_opcode::STOP);
    program.push_opcode(zkevm_opcode::JUMPDEST);
    opcode_tester_block_loader loader(program);
    zkevm_basic_input_generator trace((abstract_block_loader *)(&loader));
    BOOST_REQUIRE(trace.get_execution_status());
    const auto steps = trace.zkevm_states();
    const auto events = trace.copy_events();
    const auto rw = trace.short_rw_operations();
    std::set<std::vector<value>> rw_rows {std::vector<value>(7)}, copy_rows {std::vector<value>(8)}, code_headers;
    const auto codes = trace.bytecodes();
    for (const auto &[bytes, hash] : codes.get_data())
        code_headers.insert({0, 0, bytes.size(), 0, w_hi<field>(hash), w_lo<field>(hash)});
    for (const auto &op : rw)
        rw_rows.insert({std::size_t(op.op), op.id, op.address, op.rw_counter, op.is_write, w_hi<field>(op.value),
                        w_lo<field>(op.value)});
    std::size_t copies = 0;
    for (const auto &event : events) {
        copy_rows.insert({1, 0, copy_op_to_num(event.source_type), w_hi<field>(event.source_id),
                          w_lo<field>(event.source_id), event.src_counter_1, event.src_counter_2, event.length});
        copy_rows.insert({1, 1, copy_op_to_num(event.destination_type), w_hi<field>(event.destination_id),
                          w_lo<field>(event.destination_id), event.dst_counter_1, event.dst_counter_2, event.length});
        if (event.source_type != copy_operand_type::memory || event.destination_type != copy_operand_type::memory)
            continue;
        ++copies;
        const std::vector<uint8_t> expected =
            event.dst_counter_1 == 64 ? std::vector<uint8_t> {0, 0, 0} : std::vector<uint8_t> {0x10, 0x20, 0x30};
        BOOST_CHECK(event.get_bytes() == expected);
        for (std::size_t i = 0; i < expected.size(); ++i) {
            BOOST_CHECK(rw_rows.count({std::size_t(rw_operation_type::memory), w_lo<field>(event.source_id),
                                       event.src_counter_1 + i, event.src_counter_2 + i, 0, 0, expected[i]}));
            BOOST_CHECK(rw_rows.count({std::size_t(rw_operation_type::memory), w_lo<field>(event.destination_id),
                                       event.dst_counter_1 + i, event.dst_counter_2 + i, 1, 0, expected[i]}));
        }
    }
    BOOST_REQUIRE_EQUAL(copies, 3);
    std::size_t verified = 0;
    for (std::size_t i = 0; i + 1 < steps.size(); ++i) {
        const auto &step = steps[i];
        const bool mcopy = step.opcode() == opcode_to_number(zkevm_opcode::MCOPY);
        const bool codecopy = step.opcode() == opcode_to_number(zkevm_opcode::CODECOPY);
        const bool retcopy = step.opcode() == opcode_to_number(zkevm_opcode::RETURNDATACOPY);
        const bool retsize = step.opcode() == opcode_to_number(zkevm_opcode::RETURNDATASIZE);
        if (!mcopy && !codecopy && !retcopy && !retsize)
            continue;
        if (retsize)
            BOOST_CHECK_EQUAL(step.returndatasize(), step.lastsubcall_id() ? 3u : 0u);
        ++verified;
        const auto n = retsize ? 1u : 2u;
        snark::plonk_assignment_table<field> assignment(57, 0, 0, 0);
        context<field, assign> witnesses(assignment, n + 1);
        std::vector<std::size_t> columns(48);
        std::iota(columns.begin(), columns.end(), 0);
        auto scratch = witnesses.subcontext(columns, 0, n);
        if (mcopy)
            big::zkevm_mcopy_bbf<field, assign> {scratch, step};
        else if (codecopy)
            big::zkevm_codecopy_bbf<field, assign> {scratch, step};
        else if (retcopy)
            big::zkevm_returndatacopy_bbf<field, assign> {scratch, step};
        else
            big::zkevm_returndatasize_bbf<field, assign> {scratch, step};
        std::vector<big::state_vars<field, check>> state_rows(n + 2);
        for (std::size_t row = 0; row <= n; ++row) {
            const auto &s = row == n ? steps[i + 1] : step;
            auto cell = [&](unsigned col, value v) {
                assignment.witness(col, row) = v;
                return var(col, row, false, var::column_type::witness);
            };
            auto &state = state_rows[row + 1];
            state.bytecode_hash_hi = cell(55, w_hi<field>(s.bytecode_hash()));
            state.bytecode_hash_lo = cell(56, w_lo<field>(s.bytecode_hash()));
            state.pc = cell(48, s.pc());
            state.call_id = cell(49, s.call_id());
            state.stack_size = cell(50, s.stack_size());
            state.memory_size = cell(51, s.memory_size());
            state.rw_counter = cell(52, s.rw_counter());
            state.gas_lo = cell(53, s.gas() & 65535);
            state.gas_hi = cell(54, s.gas() >> 16);
        }
        context<field, check> constraints(assignment.get_description(), n + 1);
        auto gates = constraints.subcontext(columns, 0, n);
        const big::zkevm_state_vars<field> view(state_rows, n);
        if (mcopy)
            big::zkevm_mcopy_bbf<field, check> {gates, view};
        else if (codecopy)
            big::zkevm_codecopy_bbf<field, check> {gates, view};
        else if (retcopy)
            big::zkevm_returndatacopy_bbf<field, check> {gates, view};
        else
            big::zkevm_returndatasize_bbf<field, check> {gates, view};
        for (const auto &[rows, group] : gates.get_constraints())
            for (const auto row : rows)
                for (const auto &[eq, name] : group)
                    BOOST_REQUIRE(eq.evaluate(row, assignment).is_zero());
        if (mcopy) {
            // With a zero-gas successor, one less gas than the oracle's exact
            // cost cannot satisfy the packed success transition.
            auto short_gas = assignment;
            const auto charge = step.gas() - steps[i + 1].gas();
            for (std::size_t row = 0; row <= n; ++row) {
                short_gas.witness(53, row) = row == n ? 0 : charge - 1;
                short_gas.witness(54, row) = 0;
            }
            bool rejected = false;
            for (const auto &[rows, group] : gates.get_constraints())
                for (const auto row : rows)
                    for (const auto &[eq, name] : group)
                        rejected |= !eq.evaluate(row, short_gas).is_zero();
            BOOST_CHECK(rejected);
        }
        bool checked_effect = false;
        for (const auto &[rows, group] : gates.get_lookup_constraints())
            for (const auto row : rows) {
                for (const auto &[name, tuple] : group) {
                    std::vector<value> v;
                    for (const auto &x : tuple)
                        v.push_back(x.evaluate(row, assignment));
                    if (name == "chunk_16_bits/full") {
                        BOOST_REQUIRE_LE(v[0].to_integral(), 65535);
                        continue;
                    }
                    if (name == "zkevm_bytecode") {
                        BOOST_REQUIRE(code_headers.count(v));
                        continue;
                    }
                    BOOST_REQUIRE(name == "zkevm_rw" || name == "zkevm_copy");
                    const auto &table = name == "zkevm_rw" ? rw_rows : copy_rows;
                    BOOST_REQUIRE(table.count(v));
                    if ((!retsize && name == "zkevm_copy" && v[0] == 1 && v[1] == 1) ||
                        (retsize && name == "zkevm_rw" && v[4] == 1)) {
                        v.back() += 1;
                        BOOST_CHECK(!table.count(v));
                        checked_effect = true;
                    }
                }
            }
        BOOST_CHECK(checked_effect || (!retsize && step.stack_top(2) == 0));
    }
    BOOST_CHECK_EQUAL(verified, 12);

    // Authenticate each copied byte even if the event and the destination RW table agree on a forged byte.
    using copy = big::copy<field, assign>;
    typename copy::input_type input {};
    input.rlc_challenge = 7;
    input.rw_operations = rw;
    input.bytecodes = trace.bytecodes();
    input.copy_events = events;
    input.keccak_buffers = trace.keccaks();
    std::size_t code_rows = 0;
    for (const auto &[bytes, hash] : codes.get_data())
        if (!bytes.empty())
            code_rows += 1 + bytes.size();
    circuit_builder<field, big::copy, std::size_t, std::size_t, std::size_t, std::size_t> builder(48, 512, 16,
                                                                                                  code_rows);
    auto satisfied = [&](const auto &in) {
        auto [assignment, component, description] = builder.assign(in);
        return builder.is_satisfied(assignment, {.thread_pool_size = 1});
    };
    BOOST_REQUIRE(satisfied(input));
    auto inconsistent = input;
    ++inconsistent.copy_events.front().length;
    BOOST_CHECK_THROW(builder.assign(inconsistent), std::invalid_argument);
    for (auto source : {copy_operand_type::bytecode, copy_operand_type::zero}) {
        auto altered = input;
        auto it = std::find_if(altered.copy_events.begin(), altered.copy_events.end(),
                               [&](const auto &event) { return event.source_type == source; });
        BOOST_REQUIRE(it != altered.copy_events.end());
        auto counter = it->dst_counter_2;
        auto replacement =
            source == copy_operand_type::zero ?
                zero_memory_copy_event(std::size_t(it->destination_id), it->dst_counter_1, counter, it->length) :
                codecopy_copy_event(it->source_id, it->src_counter_1, std::size_t(it->destination_id),
                                    it->dst_counter_1, counter, it->length);
        auto bytes = it->get_bytes();
        bytes[0] ^= 1;
        for (auto byte : bytes)
            replacement.push_byte(byte);
        *it = replacement;
        auto write = std::find_if(altered.rw_operations.begin(), altered.rw_operations.end(), [&](const auto &op) {
            return op.op == rw_operation_type::memory && op.is_write && op.rw_counter == counter;
        });
        BOOST_REQUIRE(write != altered.rw_operations.end());
        write->value = bytes[0];
        BOOST_CHECK(!satisfied(altered));
    }
}
