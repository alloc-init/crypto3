#define BOOST_TEST_MODULE blueprint_zkevm_mcopy_protocol

#include <algorithm>
#include <map>

#include <boost/property_tree/json_parser.hpp>
#include <boost/test/unit_test.hpp>
#include <nil/blueprint/zkevm_bbf/input_generators/basic_input_generator.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/opcode_tester.hpp>
#include "fixture_bytecode.hpp"

using namespace nil::blueprint::bbf;

BOOST_AUTO_TEST_CASE(replay_pinned_nil_and_paris) {
    using boost::property_tree::ptree;
    ptree nil_cases, paris_cases;
    const auto directory = std::string(TEST_DATA_DIR) + "mcopy/";
    boost::property_tree::read_json(directory + "nil.json", nil_cases);
    boost::property_tree::read_json(directory + "paris.json", paris_cases);
    BOOST_REQUIRE_EQUAL(nil_cases.size(), paris_cases.size());
    std::map<std::string, ptree> paris_by_name;
    for (const auto &[_, v] : paris_cases)
        paris_by_name.emplace(v.get<std::string>("name"), v);

    for (const auto &[_, v] : nil_cases) {
        const auto name = v.get<std::string>("name");
        BOOST_TEST_CONTEXT(name) {
            const auto &paris = paris_by_name.at(name);
            const auto program = opcode_fixtures::program(byte_vector_from_hex_string(v.get<std::string>("bytecode")));
            const auto budget = v.get<std::size_t>("entry_gas") + 21000;
            for (auto protocol : {evm_execution_protocol::ethereum_paris, evm_execution_protocol::nil_evmpp}) {
                opcode_tester_block_loader loader(program, budget);
                zkevm_basic_input_generator trace((abstract_block_loader *)&loader, calldata_copy_offsets::bounded,
                                                  exceptional_rollback::empty_only, protocol);
                const bool on_paris = protocol == evm_execution_protocol::ethereum_paris;
                if (on_paris && paris.get<bool>("invalid_opcode")) {
                    BOOST_CHECK(!trace.get_execution_status());
                    continue;
                }
                BOOST_REQUIRE(trace.get_execution_status());
                const auto states = trace.zkevm_states();
                if (v.get_optional<std::string>("error")) {
                    BOOST_CHECK(std::ranges::any_of(states, [](const auto &s) {
                        return s.opcode() == opcode_to_number(zkevm_opcode::error_mcopy);
                    }));
                    for (const auto &event : trace.copy_events())
                        BOOST_CHECK(!(event.source_type == copy_operand_type::memory &&
                                      event.destination_type == copy_operand_type::memory));
                    continue;
                }
                const auto &last = v.get_child("structLogs").back().second;
                const auto stop = std::ranges::find_if(states, [](const auto &s) { return s.opcode() == 0; });
                BOOST_REQUIRE(stop != states.end());
                BOOST_CHECK_EQUAL(stop->pc(), last.get<std::size_t>("pc"));
                BOOST_CHECK_EQUAL(stop->gas(),
                                  on_paris ? paris.get<std::size_t>("gas_remaining") : last.get<std::size_t>("gas"));

                std::vector<std::uint8_t> expected;
                for (const auto &[_, word] : last.get_child("memory")) {
                    const auto bytes = byte_vector_from_hex_string(word.data());
                    expected.insert(expected.end(), bytes.begin(), bytes.end());
                }
                BOOST_REQUIRE_EQUAL(memory_size_word_util(stop->memory_size()) * 32, expected.size());
                std::vector<std::uint8_t> memory(expected.size());
                auto accesses = trace.short_rw_operations();
                std::ranges::sort(accesses, {}, &short_rw_operation::rw_counter);
                for (const auto &rw : accesses) {
                    if (rw.op != rw_operation_type::memory || rw.id != stop->call_id())
                        continue;
                    const auto address = std::size_t(rw.address);
                    BOOST_REQUIRE_LT(address, memory.size());
                    if (rw.is_write)
                        memory[address] = static_cast<std::uint8_t>(rw.value);
                    else
                        BOOST_CHECK_EQUAL(static_cast<unsigned>(memory[address]), std::size_t(rw.value));
                }
                BOOST_CHECK(memory == expected);
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(clz_stays_outside_both_pinned_instruction_sets) {
    zkevm_opcode_tester program;
    program.push_opcode(zkevm_opcode::PUSH1, 1u);
    program.push_opcode(zkevm_opcode::CLZ);
    program.push_opcode(zkevm_opcode::STOP);
    for (auto protocol : {evm_execution_protocol::ethereum_paris, evm_execution_protocol::nil_evmpp}) {
        opcode_tester_block_loader loader(program, 25000);
        zkevm_basic_input_generator trace((abstract_block_loader *)&loader, calldata_copy_offsets::bounded,
                                          exceptional_rollback::empty_only, protocol);
        BOOST_CHECK(!trace.get_execution_status());
    }
}
