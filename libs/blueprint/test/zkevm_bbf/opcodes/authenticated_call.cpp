#define BOOST_TEST_MODULE blueprint_zkevm_authenticated_call

#include <boost/property_tree/json_parser.hpp>
#include <boost/test/unit_test.hpp>
#include <nil/crypto3/algebra/curves/alt_bn128.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/alt_bn128.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/babybear.hpp>
#include <nil/blueprint/zkevm_bbf/input_generators/basic_input_generator.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/opcode_tester.hpp>
#include <nil/blueprint/zkevm_bbf/opcodes/authenticated_call_profile.hpp>
#include "call_fixture.hpp"
#include "fixture_bytecode.hpp"

using namespace nil::blueprint;
using namespace nil::blueprint::bbf;
BOOST_GLOBAL_FIXTURE(zkEVMGlobalFixture);

namespace {
    using protocol = evm_execution_protocol;
    using profile = zkevm_common::authenticated_call_profile;
    using small = nil::crypto3::algebra::fields::babybear;
    using big = nil::crypto3::algebra::curves::alt_bn128_254::scalar_field_type;

    boost::property_tree::ptree fixture(std::string file) {
        boost::property_tree::ptree result;
        boost::property_tree::read_json(std::string(TEST_DATA_DIR) + "static_call/" + file, result);
        return result;
    }

    template<class Field>
    void check_execution(const zkevm_basic_input_generator &trace, const static_call_result &result, protocol rules,
                         zkevm_opcode opcode, std::string_view name, bool address_cases = false) {
        profile params;
        params.protocol = rules;
        params.opcode = opcode;
        params.bytecode_rows = result.parent_code.length + 4;
        params.input_bytes = result.arguments.size();
        params.return_bytes = result.copied.size();
        circuit_builder<Field, zkevm_common::authenticated_call_executor, profile> builder(params);
        typename zkevm_common::authenticated_call_executor<Field, GenerationStage::assignment>::input_type input {};
        input.rlc_challenge = 7;
        input.bytecodes = trace.bytecodes();
        input.rw_operations = trace.short_rw_operations();
        input.copy_events = trace.copy_events();
        input.state_operations = trace.state_operations();
        input.zkevm_states = trace.zkevm_states();
        input.timeline = trace.timeline();
        input.call_state_data = trace.call_state_data();
        input.identity_calls = trace.identity_calls();
        input.static_result = result.fields<typename Field::value_type>();
        auto satisfied = [&] {
            auto [assignment, component, shape] = builder.assign(input);
            return builder.is_satisfied(assignment, {.thread_pool_size = 2});
        };
        BOOST_REQUIRE_MESSAGE(satisfied(), name);
        const auto open = std::ranges::find_if(
            input.zkevm_states, [&](const auto &step) { return step.opcode() == opcode_to_number(opcode); });
        BOOST_REQUIRE(open != input.zkevm_states.end());
        if (name == "self-return") {
            auto [witness, component, shape] = builder.assign(input);
            const auto &frames =
                builder.get_circuit().get_reserved_dynamic_tables().at("zkevm_call_frames")->lookup_table;
            const auto &columns = frames.lookup_options.at(0);
            constexpr std::size_t active = 0, parent_code = 3, parent_pc = 4, retained_gas = 9, child_code = 11;
            constexpr std::size_t frame_row = 1;
            BOOST_REQUIRE(witness.witness(columns.at(active).index, frame_row) == 1);
            BOOST_REQUIRE(witness.witness(columns.at(parent_pc).index, frame_row) == result.pc);
            BOOST_REQUIRE(witness.witness(columns.at(child_code).index, frame_row) ==
                          witness.witness(columns.at(parent_code).index, frame_row));
            for (auto col : {parent_pc, retained_gas, child_code}) {
                auto &cell = witness.witness(columns.at(col).index, frame_row);
                cell += 1;
                BOOST_CHECK_MESSAGE(!builder.is_satisfied(witness, {.thread_pool_size = 2}),
                                    "modified frame column " << col);
                cell -= 1;
            }
        }
        if (address_cases) {
            // Identity never reads the root's address. Relabel its public input and
            // corresponding RW source together to isolate the protocol's address rule.
            const auto row = std::ranges::find_if(input.rw_operations, [&](const auto &op) {
                return op.op == rw_operation_type::call_context && op.id == open->call_id() &&
                       op.address == std::size_t(call_context_field::call_context_address);
            });
            BOOST_REQUIRE(row != input.rw_operations.end());
            std::fill_n(input.static_result->begin(), 10, 0);
            for (auto address : {9, 10, 0x14, 0xd0, 0xdb, 0xfd}) {
                input.static_result->at(9) = address;
                row->value = address;
                BOOST_CHECK_MESSAGE(satisfied() == direct_call_accepts_root(rules, address),
                                    "root address " << address);
            }
        } else if (name == "self-return" || name == "CALL-self-mcopy") {
            input.static_result->back() += 1;
            BOOST_CHECK(!satisfied());
            input.static_result->back() -= 1;
            const auto read = std::ranges::find_if(input.rw_operations, [&](const auto &row) {
                return row.op == rw_operation_type::stack && !row.is_write && row.id == open->call_id() &&
                       row.rw_counter == open->rw_counter() + 2;
            });
            BOOST_REQUIRE(read != input.rw_operations.end());
            read->value = 1;
            BOOST_CHECK(!satisfied());
        }
    }
}    // namespace

BOOST_FIXTURE_TEST_CASE(authenticated_calls_match_paris_and_nil, CircuitTestFixture) {
    for (const auto &[file, rules] :
         {std::pair {"call-paris.json", protocol::ethereum_paris}, std::pair {"mcopy-nil.json", protocol::nil_evmpp}}) {
        const auto data = fixture(file);
        const auto address = hex_string_to_bytes("0x" + data.get<std::string>("address"));
        const auto budget = data.get<std::size_t>("gas_limit");
        for (const auto &entry : data.get_child("cases")) {
            const auto &v = entry.second;
            const auto name = v.get<std::string>("name");
            const auto opcode = opcode_from_number(v.get<unsigned>("opcode", 0xf1));
            const auto bytes = hex_string_to_bytes("0x" + v.get<std::string>("bytecode"));
            const auto result = opcode_fixtures::call_result(v, address, bytes, budget);
            opcode_tester_block_loader loader(opcode_fixtures::program(bytes), budget);
            zkevm_basic_input_generator trace(&loader, calldata_copy_offsets::bounded, exceptional_rollback::empty_only,
                                              std::nullopt, rules, opcode);
            BOOST_REQUIRE_MESSAGE(trace.get_execution_status(), name);
            BOOST_TEST_CONTEXT(name) {
                if (should_run_circuit("zkevm-s"))
                    check_execution<small>(trace, result, rules, opcode, name);
                if (should_run_circuit("zkevm"))
                    check_execution<big>(trace, result, rules, opcode, name);
            }
        }
    }
}

BOOST_FIXTURE_TEST_CASE(authenticated_root_addresses, CircuitTestFixture) {
    const auto data = fixture("call-paris.json");
    const auto account = hex_string_to_bytes("0x" + data.get<std::string>("address"));
    const auto budget = data.get<std::size_t>("gas_limit");
    for (const auto &entry : data.get_child("cases")) {
        const auto &v = entry.second;
        const auto name = v.get<std::string>("name");
        if (name != "identity" && name != "self-return")
            continue;
        const auto original = hex_string_to_bytes("0x" + v.get<std::string>("bytecode"));
        for (auto root : {0x0a, 0x11}) {
            if (name == "identity" && root == 0x11)
                continue;
            auto bytes = original;
            auto result = opcode_fixtures::call_result(v, account, original, budget);
            std::optional<zkevm_word_type> address;
            if (name == "self-return") {
                address = root;
                auto operand = std::search(bytes.begin(), bytes.end(), account.begin(), account.end());
                BOOST_REQUIRE(operand != bytes.end());
                result.parent_address.fill(0);
                result.parent_address.back() = root;
                std::copy(result.parent_address.begin(), result.parent_address.end(), operand);
                result.parent_code.keccak = w_to_8(nil::blueprint::bbf::zkevm_keccak_hash(bytes));
            }
            for (auto rules : {protocol::ethereum_paris, protocol::nil_evmpp}) {
                opcode_tester_block_loader loader(opcode_fixtures::program(bytes), budget, address);
                zkevm_basic_input_generator trace(&loader, calldata_copy_offsets::bounded,
                                                  exceptional_rollback::empty_only, std::nullopt, rules,
                                                  zkevm_opcode::CALL);
                if (name == "self-return" && rules == protocol::nil_evmpp) {
                    BOOST_CHECK(!trace.get_execution_status());
                    continue;
                }
                BOOST_REQUIRE(trace.get_execution_status());
                if (should_run_circuit("zkevm-s"))
                    check_execution<small>(trace, result, rules, zkevm_opcode::CALL, "address", name == "identity");
                if (should_run_circuit("zkevm"))
                    check_execution<big>(trace, result, rules, zkevm_opcode::CALL, "address", name == "identity");
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(ordinary_root_address_ranges_match_each_protocol) {
    for (unsigned address : {0, 1, 4, 9}) {
        BOOST_CHECK(!direct_call_accepts_root(protocol::ethereum_paris, address));
        BOOST_CHECK(!direct_call_accepts_root(protocol::nil_evmpp, address));
    }
    for (unsigned address : {10, 17, 18, 19, 0xd0, 0xda, 0xfc, 0xff}) {
        BOOST_CHECK(direct_call_accepts_root(protocol::ethereum_paris, address));
        BOOST_CHECK(!direct_call_accepts_root(protocol::nil_evmpp, address));
    }
    for (unsigned address : {20, 0xcf, 0xdb, 0xfb, 0x100, 0xffff, 0x10000}) {
        BOOST_CHECK(direct_call_accepts_root(protocol::ethereum_paris, address));
        BOOST_CHECK(direct_call_accepts_root(protocol::nil_evmpp, address));
    }
}
