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

#include <cstdlib>
#include <optional>
#include <string_view>
#include <unordered_map>
#define BOOST_TEST_MODULE blueprint_zkevm_vmtrace_test

#include <sstream>

#include <boost/assert.hpp>
#include <boost/algorithm/string.hpp>
#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/curves/pallas.hpp>
#include <nil/crypto3/algebra/curves/vesta.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/babybear.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/pallas.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/vesta.hpp>
#include <nil/crypto3/algebra/fields/babybear/base_field.hpp>
#include <nil/crypto3/algebra/random_element.hpp>

#include <nil/crypto3/hash/algorithm/hash.hpp>
#include <nil/crypto3/hash/sha2.hpp>
#include <nil/crypto3/hash/keccak.hpp>

#include <nil/crypto3/zk/snark/arithmetization/plonk/params.hpp>

#include <nil/blueprint/zkevm_bbf/types/hashed_buffers.hpp>
#include <nil/blueprint/zkevm_bbf/types/short_rw_operation.hpp>
#include <nil/blueprint/zkevm_bbf/types/state_operation.hpp>
#include <nil/blueprint/zkevm_bbf/types/copy_event.hpp>
#include <nil/blueprint/zkevm_bbf/types/zkevm_state.hpp>

#include <nil/blueprint/zkevm_bbf/loaders/vmtrace.hpp>
#include <nil/blueprint/zkevm_bbf/input_generators/basic_input_generator.hpp>
#include <nil/blueprint/blueprint/plonk/circuit.hpp>
#include <nil/blueprint/blueprint/plonk/assignment.hpp>

// #include <nil/blueprint/zkevm_bbf/zkevm.hpp>
// #include <nil/blueprint/zkevm_bbf/rw.hpp>
// //#include <nil/blueprint/zkevm_bbf/rw_small_field.hpp>
// #include <nil/blueprint/zkevm_bbf/copy.hpp>
// #include <nil/blueprint/zkevm_bbf/bytecode.hpp>
// #include <nil/blueprint/zkevm_bbf/keccak.hpp>
// #include <nil/blueprint/zkevm_bbf/exp.hpp>
// #include <nil/blueprint/zkevm_bbf/call_commit.hpp>

#include "./circuit_test_fixture.hpp"

using namespace nil::crypto3;
using namespace nil::blueprint;
using namespace nil::blueprint::bbf;

class zkEVMVmTraceTestFixture : public CircuitTestFixture {
protected:
    bool check_trace = false;
    bool empty_machine_run = false;
    bool assign = false;

public:
    zkEVMVmTraceTestFixture() : CircuitTestFixture() {
        std::size_t argc = boost::unit_test::framework::master_test_suite().argc;
        auto &argv = boost::unit_test::framework::master_test_suite().argv;

        for (std::size_t i = 0; i < argc; i++) {
            std::string arg(argv[i]);
            if (arg == "--empty-machine-run") {
                empty_machine_run = true;
            }
            if (arg == "--check-trace") {
                check_trace = true;
            }
            if (arg == "--assign") {
                assign = true;
            }
        }
        if (!empty_machine_run && !assign) {
            check_trace = true;
        }
    }

    template<typename field_type>
    void complex_test(std::string path, const l1_size_restrictions &max_sizes) {
        {
            if (empty_machine_run) {
                nil::blueprint::bbf::vmtrace_block_loader loader(path);
                nil::blueprint::bbf::zkevm_basic_evm evm((abstract_block_loader *)(&loader));
                evm.execute_blocks();
                BOOST_REQUIRE(evm.get_execution_status());
            }
            if (check_trace) {
                nil::blueprint::bbf::vmtrace_block_loader loader(path);
                nil::blueprint::bbf::zkevm_vmtrace_trace_checker trace_checker(&loader);
                BOOST_REQUIRE(trace_checker.get_execution_status());
            }
            if (!assign)
                return;

            nil::blueprint::bbf::vmtrace_block_loader loader(path);
            zkevm_basic_input_generator circuit_inputs((abstract_block_loader *)(&loader),
                                                       calldata_copy_offsets::native,
                                                       exceptional_rollback::modified_state);
            BOOST_REQUIRE(circuit_inputs.get_execution_status());
            BOOST_LOG_TRIVIAL(info) << circuit_inputs.print_statistics();
        }
        std::cout << "Done" << std::endl;
        return;

        // using integral_type = typename field_type::integral_type;
        // using value_type = typename field_type::value_type;

        // integral_type base16 = integral_type(1) << 16;

        // std::size_t max_keccak_blocks = max_sizes.max_keccak_blocks;
        // std::size_t max_bytecode = max_sizes.max_bytecode;
        // std::size_t max_mpt = max_sizes.max_mpt;
        // std::size_t max_rw = max_sizes.max_rw;
        // std::size_t max_copy = max_sizes.max_copy;
        // std::size_t max_zkevm_rows = max_sizes.max_zkevm_rows;
        // std::size_t max_exponentiations = max_sizes.max_exponentiations;
        // std::size_t max_exp_rows = max_sizes.max_exp_rows;
        // std::size_t max_state = max_sizes.max_state;

        // typename copy<field_type, GenerationStage::ASSIGNMENT>::input_type copy_assignment_input;
        // copy_assignment_input.rlc_challenge = 7;
        // copy_assignment_input.bytecodes = circuit_inputs.bytecodes();
        // copy_assignment_input.keccak_buffers = circuit_inputs.keccaks();
        // copy_assignment_input.rw_operations = circuit_inputs.rw_operations();
        // copy_assignment_input.copy_events = circuit_inputs.copy_events();
        // copy_assignment_input.call_commits = circuit_inputs.call_commits();

        // typename zkevm<field_type, GenerationStage::ASSIGNMENT>::input_type zkevm_assignment_input;
        // zkevm_assignment_input.rlc_challenge = 7;
        // zkevm_assignment_input.bytecodes = circuit_inputs.bytecodes();
        // zkevm_assignment_input.keccak_buffers = circuit_inputs.keccaks();
        // zkevm_assignment_input.rw_operations = circuit_inputs.rw_operations();
        // zkevm_assignment_input.copy_events = circuit_inputs.copy_events();
        // zkevm_assignment_input.zkevm_states = circuit_inputs.zkevm_states();
        // zkevm_assignment_input.exponentiations = circuit_inputs.exponentiations();

        // typename nil::blueprint::bbf::rw<field_type,nil::blueprint::bbf::GenerationStage::ASSIGNMENT>::input_type
        // rw_assignment_input; rw_assignment_input.rw_operations = circuit_inputs.rw_operations();
        // rw_assignment_input.call_commits = circuit_inputs.call_commits();

        // typename
        // nil::blueprint::bbf::call_commit<field_type,nil::blueprint::bbf::GenerationStage::ASSIGNMENT>::input_type
        // call_commit_assignment_input; call_commit_assignment_input.rw_operations = circuit_inputs.rw_operations();
        // call_commit_assignment_input.call_commits = circuit_inputs.call_commits();

        // typename zkevm_keccak<field_type,GenerationStage::ASSIGNMENT>::input_type keccak_assignment_input;
        // keccak_assignment_input.rlc_challenge = 7;
        // keccak_assignment_input.private_input = circuit_inputs.keccaks();

        // typename bytecode<field_type, GenerationStage::ASSIGNMENT>::input_type bytecode_assignment_input;
        // bytecode_assignment_input.rlc_challenge = 7;
        // bytecode_assignment_input.bytecodes = circuit_inputs.bytecodes();
        // bytecode_assignment_input.keccak_buffers = circuit_inputs.keccaks();

        // auto exp_assignment_input = circuit_inputs.exponentiations();

        // bool result{false};
        // const std::string zkevm_circuit = "zkevm";
        // if (should_run_circuit(zkevm_circuit)) {
        //     std::cout << "circuit '" << zkevm_circuit << "'" << std::endl;

        //     // Max_rows, max_bytecode, max_rw
        //     result = test_bbf_component<field_type, nil::blueprint::bbf::zkevm>(
        //         zkevm_circuit,
        //         {}, zkevm_assignment_input,
        //         max_zkevm_rows,
        //         max_copy,
        //         max_rw,
        //         max_exponentiations,
        //         max_bytecode
        //     );
        //     BOOST_ASSERT(result);
        // }
        // return;

        // const std::string exp_circuit = "exp";
        // if (should_run_circuit(exp_circuit)) {
        //     // Max_copy, Max_rw, Max_keccak, Max_bytecode
        //     result =test_bbf_component<field_type, nil::blueprint::bbf::exponentiation>(
        //         exp_circuit,
        //         {}, exp_assignment_input,
        //         max_exp_rows,
        //         max_exponentiations
        //     );
        //     BOOST_ASSERT(result);
        //     std::cout << std::endl;
        // }

        // const std::string copy_circuit = "copy";
        // if (should_run_circuit(copy_circuit)) {
        //     std::cout << "circuit '" << copy_circuit << "'" << std::endl;

        //     // Max_copy, Max_rw, Max_keccak, Max_bytecode
        //     result =test_bbf_component<field_type, nil::blueprint::bbf::copy>(
        //         copy_circuit,
        //         {7}, copy_assignment_input,
        //         max_copy, max_rw, max_keccak_blocks, max_bytecode, max_state
        //     );
        //     BOOST_ASSERT(result);
        //     std::cout << std::endl;
        // }

        // const std::string keccak_circuit = "keccak";
        // if (should_run_circuit(keccak_circuit)) {
        //     std::cout << "circuit '" << keccak_circuit << "'" << std::endl;

        //     // Max_keccak
        //     result = test_bbf_component<field_type, nil::blueprint::bbf::zkevm_keccak>(
        //         keccak_circuit,
        //         {}, keccak_assignment_input,max_keccak_blocks
        //     );
        //     BOOST_ASSERT(result);
        //     std::cout << std::endl;
        // }

        // const std::string bytecode_circuit = "bytecode";
        // if (should_run_circuit(bytecode_circuit)) {
        //     std::cout << "circuit '" << bytecode_circuit << "'" << std::endl;

        //     // Max_bytecode, max_bytecode
        //     result = test_bbf_component<field_type, nil::blueprint::bbf::bytecode>(
        //         bytecode_circuit,
        //         {7}, bytecode_assignment_input, max_bytecode, max_keccak_blocks
        //     );
        //     BOOST_ASSERT(result);

        //     std::cout << std::endl;
        // }

        // const std::string rw_circuit = "rw";
        // if (should_run_circuit(rw_circuit)) {
        //     std::cout << "circuit '" << rw_circuit << "'" << std::endl;

        //     // Max_rw, Max_mpt
        //     result = test_bbf_component<field_type, nil::blueprint::bbf::rw>(
        //         rw_circuit,
        //         {}, rw_assignment_input, max_rw, max_mpt, max_state
        //     );
        //     BOOST_ASSERT(result);

        //     // using small_field_type = typename algebra::fields::babybear;
        //     // // Max_rw, Max_mpt
        //     // result = test_bbf_component<small_field_type, nil::blueprint::bbf::rw_small_field>(
        //     //     rw_circuit,
        //     //     {}, rw_assignment_input, max_rw, max_mpt
        //     // );
        //     // BOOST_ASSERT(result);
        //     std::cout << std::endl;
        // }

        // const std::string call_commit_circuit = "call_commit";
        // if (should_run_circuit(call_commit_circuit)) {
        //     std::cout << "circuit '" << call_commit_circuit << "'" << std::endl;

        //     // Max_rw, Max_mpt
        //     result = test_bbf_component<field_type, nil::blueprint::bbf::call_commit>(
        //         call_commit_circuit,
        //         {}, call_commit_assignment_input, max_rw, max_state
        //     );
        //     BOOST_ASSERT(result);
        //     std::cout << std::endl;
        // }
    }
};

// Remember that in production sizes should be preset.
// Here they are different for different tests just for fast and easy testing
BOOST_GLOBAL_FIXTURE(zkEVMGlobalFixture);
BOOST_AUTO_TEST_CASE(vmtrace_push_and_stop) {
    vmtrace_block_loader loader("vmtrace_minimal/");
    zkevm_vmtrace_trace_checker checker(&loader);
    BOOST_REQUIRE(checker.get_execution_status());
}

namespace {
    class vmtrace_test_loader : public vmtrace_block_loader {
        std::vector<std::uint8_t> code;
        boost::property_tree::ptree ops;
        std::size_t gas;

    public:
        std::vector<std::uint8_t> child_code {0x00};
        std::optional<std::size_t> sender_balance;
        vmtrace_test_loader(std::vector<std::uint8_t> code, const std::string &trace, std::size_t gas) :
            vmtrace_block_loader("vmtrace_minimal/"), code(std::move(code)), gas(gas) {
            std::istringstream input(trace);
            boost::property_tree::read_json(input, ops);
        }

        void set_reported_outcome(const std::string &status, const std::string &error) {
            tx_list.at(0).put("receipt.status", status);
            tx_list.at(0).put("execution_trace.call_trace.error", error);
        }

        auto load_transaction(std::size_t order) -> decltype(vmtrace_block_loader::load_transaction(order)) override {
            auto transaction = vmtrace_block_loader::load_transaction(order);
            auto &tx = std::get<0>(transaction);
            auto &accounts = std::get<1>(transaction);
            tx.gas = gas;
            if (sender_balance)
                accounts.at(tx.from).balance = *sender_balance;
            accounts.at(tx.to).bytecode = code;
            accounts[0x40].bytecode = child_code;
            tx_trace_tree.put_child("vmTrace.ops", ops);
            return transaction;
        }
    };

    bool accepts_trace(std::vector<std::uint8_t> code, const std::string &trace, std::size_t gas = 21010) {
        vmtrace_test_loader loader(std::move(code), trace, gas);
        return zkevm_vmtrace_trace_checker(&loader).get_execution_status();
    }
}    // namespace

BOOST_AUTO_TEST_CASE(vmtrace_checks_frame_boundaries) {
    const std::string push = R"({"op":"PUSH1","cost":3,"pc":0,"ex":{"used":7,"push":["0x2a"]}})";
    const std::string stop = R"({"op":"STOP","cost":0,"pc":2,"ex":{"used":7}})";
    const std::vector<std::uint8_t> code {0x60, 0x2a, 0x00};
    BOOST_CHECK(!accepts_trace(code, "[]"));
    BOOST_CHECK(!accepts_trace(code, "[" + push + "]"));
    BOOST_CHECK(!accepts_trace(code, "[" + push + "," + stop + "," + stop + "]"));
    BOOST_CHECK(accepts_trace({0x60, 0x2a}, "[" + push + "]"));
    BOOST_CHECK(accepts_trace({0x60, 0x2a}, "[" + push + "," + stop + "]"));
    BOOST_CHECK(accepts_trace({}, "[]"));
}

BOOST_AUTO_TEST_CASE(vmtrace_accepts_randomness_opcode_names) {
    BOOST_CHECK(accepts_trace({0x44}, R"([{"op":"PREVRANDAO","cost":2,"pc":0,"ex":{"used":8,"push":["0x0"]}}])"));
    BOOST_CHECK(accepts_trace({0x44}, R"([{"op":"DIFFICULTY","cost":2,"pc":0,"ex":{"used":8,"push":["0x0"]}}])"));
    BOOST_CHECK(!accepts_trace({0x43}, R"([{"op":"PREVRANDAO","cost":2,"pc":0,"ex":{"used":8,"push":["0x12"]}}])"));
}

BOOST_AUTO_TEST_CASE(vmtrace_checks_nested_frame) {
    // STATICCALL to the STOP at address 0x40 with 100 gas and empty input and output.
    const std::vector<std::uint8_t> code {0x5f, 0x5f, 0x5f, 0x5f, 0x60, 0x40, 0x60, 0x64, 0xfa, 0x00};
    const std::string parent = R"([{"op":"PUSH0","cost":2,"pc":0,"ex":{"used":9998}},
        {"op":"PUSH0","cost":2,"pc":1,"ex":{"used":9996}}, {"op":"PUSH0","cost":2,"pc":2,"ex":{"used":9994}},
        {"op":"PUSH0","cost":2,"pc":3,"ex":{"used":9992}}, {"op":"PUSH1","cost":3,"pc":4,"ex":{"used":9989}},
        {"op":"PUSH1","cost":3,"pc":6,"ex":{"used":9986}}, {"op":"STATICCALL","cost":2700,"pc":8,"sub":{"ops":[)";
    const std::string child = R"({"op":"STOP","cost":0,"pc":0,"ex":{"used":100}})";
    const std::string end =
        R"(]},"ex":{"used":7386,"push":["0x1"]}}, {"op":"STOP","cost":0,"pc":9,"ex":{"used":7386}}])";
    BOOST_CHECK(accepts_trace(code, parent + child + end, 31000));
    BOOST_CHECK(!accepts_trace(code, parent + end, 31000));
    BOOST_CHECK(!accepts_trace(code, parent + child + "," + child + end, 31000));
}

BOOST_AUTO_TEST_CASE(vmtrace_checks_sstore_gas_boundaries) {
    auto matches = [](std::uint8_t value, std::size_t gas, std::size_t cost, bool succeeds) {
        std::ostringstream ops;
        ops << R"([{"op":"PUSH1","cost":3,"pc":0,"ex":{"used":)" << gas + 2 << "}},"
            << R"({"op":"PUSH0","cost":2,"pc":2,"ex":{"used":)" << gas << "}},"
            << R"({"op":"SSTORE","pc":3,"cost":)" << cost << R"(,"ex":)";
        if (succeeds) {
            ops << R"({"used":)" << gas - cost << R"(}},{"op":"STOP","cost":0,"pc":4,"ex":{"used":)" << gas - cost
                << "}}]";
        } else {
            ops << "null}]";
        }
        return accepts_trace({0x60, value, 0x5f, 0x55, 0x00}, ops.str(), 21005 + gas);
    };
    BOOST_CHECK(matches(1, 22100, 22100, true));    // Cold zero-to-nonzero write consumes the exact tariff.
    BOOST_CHECK(matches(1, 22099, 22100, false));
    BOOST_CHECK(matches(0, 2300, 2200, false));    // An affordable cold no-op still trips the stipend guard.
    BOOST_CHECK(matches(0, 2301, 2200, true));
}

BOOST_AUTO_TEST_CASE(vmtrace_checks_nested_sstore_halt) {
    // CALL a fresh account with 22104 gas. After PUSH1 and PUSH0 the child is one gas short.
    const std::vector<std::uint8_t> caller {0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x60, 0x40, 0x61, 0x56, 0x58, 0xf1, 0x00};
    const std::string ops = R"([{"op":"PUSH0","cost":2,"pc":0,"ex":{"used":49998}},
        {"op":"PUSH0","cost":2,"pc":1,"ex":{"used":49996}},{"op":"PUSH0","cost":2,"pc":2,"ex":{"used":49994}},
        {"op":"PUSH0","cost":2,"pc":3,"ex":{"used":49992}},{"op":"PUSH0","cost":2,"pc":4,"ex":{"used":49990}},
        {"op":"PUSH1","cost":3,"pc":5,"ex":{"used":49987}},{"op":"PUSH2","cost":3,"pc":7,"ex":{"used":49984}},
        {"op":"CALL","cost":24704,"pc":10,"ex":{"used":25280,"push":["0x0"]},"sub":{"ops":[
            {"op":"PUSH1","cost":3,"pc":0,"ex":{"used":22101}}, {"op":"PUSH0","cost":2,"pc":2,"ex":{"used":22099}},
            {"op":"SSTORE","cost":22100,"pc":3,"ex":null}]}},
        {"op":"STOP","cost":0,"pc":11,"ex":{"used":25280}}])";
    vmtrace_test_loader loader(caller, ops, 71000);
    loader.sender_balance = 71000;
    loader.child_code = {0x60, 0x01, 0x5f, 0x55, 0x00};
    BOOST_CHECK(zkevm_vmtrace_trace_checker(&loader).get_execution_status());
}

BOOST_AUTO_TEST_CASE(vmtrace_checks_upfront_balance) {
    // The minimal fixture has 0x10000 wei and a gas price of one wei.
    BOOST_CHECK(accepts_trace({}, "[]", 0x10000));
    BOOST_CHECK(!accepts_trace({}, "[]", 0x10001));
}

BOOST_AUTO_TEST_CASE(vmtrace_executes_omitted_invalid) {
    auto accepts_outcome = [](const std::string &status, const std::string &error) {
        vmtrace_test_loader loader({0xfe}, "[]", 21010);
        loader.set_reported_outcome(status, error);
        return zkevm_vmtrace_trace_checker(&loader).get_execution_status();
    };
    BOOST_CHECK(accepts_outcome("0x0", "invalid opcode: INVALID"));
    BOOST_CHECK(!accepts_outcome("0x1", "invalid opcode: INVALID"));
    BOOST_CHECK(!accepts_outcome("0x0", "out of gas"));
}

BOOST_AUTO_TEST_CASE(vmtrace_checks_exceptional_opcodes) {
    // POP underflows before dispatch. INVALID halts inside dispatch.
    BOOST_CHECK(accepts_trace({0x50}, R"([{"op":"POP","cost":2,"pc":0,"ex":null}])"));
    BOOST_CHECK(accepts_trace({0xfe}, R"([{"op":"INVALID","cost":0,"pc":0,"ex":null}])"));
    BOOST_CHECK(accepts_trace({0x60, 0x2a}, R"([{"op":"PUSH1","cost":3,"pc":0,"ex":null}])", 21000));
    BOOST_CHECK(!accepts_trace({0x50}, "[]"));
    BOOST_CHECK(!accepts_trace({0x50}, R"([{"op":"POP","cost":2,"pc":0,"ex":{"used":0}}])"));
    BOOST_CHECK(!accepts_trace({0x00}, R"([{"op":"STOP","cost":0,"pc":0,"ex":null}])"));
}

BOOST_FIXTURE_TEST_SUITE(zkevm_bbf_hardhat, zkEVMVmTraceTestFixture, *boost::unit_test::disabled())

BOOST_AUTO_TEST_CASE(sp1_block_18884864) {
    using field_type = typename algebra::curves::pallas::base_field_type;
    l1_size_restrictions max_sizes;

    max_sizes.max_keccak_blocks = 3;
    max_sizes.max_bytecode = 300;
    max_sizes.max_mpt = 0;
    max_sizes.max_rw = 1000;
    max_sizes.max_copy = 70;
    max_sizes.max_zkevm_rows = 500;
    max_sizes.max_exponentiations = 50;
    max_sizes.max_exp_rows = 500;
    max_sizes.max_state = 500;

    complex_test<field_type>("vmtrace/sp1_block_18884864/", max_sizes);
}

BOOST_AUTO_TEST_CASE(sp1_block_18884865) {
    using field_type = typename algebra::curves::pallas::base_field_type;
    l1_size_restrictions max_sizes;

    max_sizes.max_keccak_blocks = 3;
    max_sizes.max_bytecode = 300;
    max_sizes.max_mpt = 0;
    max_sizes.max_rw = 1000;
    max_sizes.max_copy = 70;
    max_sizes.max_zkevm_rows = 500;
    max_sizes.max_exponentiations = 50;
    max_sizes.max_exp_rows = 500;
    max_sizes.max_state = 500;

    complex_test<field_type>("vmtrace/sp1_block_18884865/", max_sizes);
}

BOOST_AUTO_TEST_CASE(sp1_block_18884866) {
    using field_type = typename algebra::curves::pallas::base_field_type;
    l1_size_restrictions max_sizes;

    max_sizes.max_keccak_blocks = 3;
    max_sizes.max_bytecode = 300;
    max_sizes.max_mpt = 0;
    max_sizes.max_rw = 1000;
    max_sizes.max_copy = 70;
    max_sizes.max_zkevm_rows = 500;
    max_sizes.max_exponentiations = 50;
    max_sizes.max_exp_rows = 500;
    max_sizes.max_state = 500;

    complex_test<field_type>("vmtrace/sp1_block_18884866/", max_sizes);
}

BOOST_AUTO_TEST_CASE(sp1_block_18884867) {
    using field_type = typename algebra::curves::pallas::base_field_type;
    l1_size_restrictions max_sizes;

    max_sizes.max_keccak_blocks = 3;
    max_sizes.max_bytecode = 300;
    max_sizes.max_mpt = 0;
    max_sizes.max_rw = 1000;
    max_sizes.max_copy = 70;
    max_sizes.max_zkevm_rows = 500;
    max_sizes.max_exponentiations = 50;
    max_sizes.max_exp_rows = 500;
    max_sizes.max_state = 500;

    complex_test<field_type>("vmtrace/sp1_block_18884867/", max_sizes);
}

BOOST_AUTO_TEST_CASE(sp1_block_18884868) {
    using field_type = typename algebra::curves::pallas::base_field_type;
    l1_size_restrictions max_sizes;

    max_sizes.max_keccak_blocks = 3;
    max_sizes.max_bytecode = 300;
    max_sizes.max_mpt = 0;
    max_sizes.max_rw = 1000;
    max_sizes.max_copy = 70;
    max_sizes.max_zkevm_rows = 500;
    max_sizes.max_exponentiations = 50;
    max_sizes.max_exp_rows = 500;
    max_sizes.max_state = 500;

    complex_test<field_type>("vmtrace/sp1_block_18884868/", max_sizes);
}

BOOST_AUTO_TEST_CASE(sp1_block_18884869) {
    using field_type = typename algebra::curves::pallas::base_field_type;
    l1_size_restrictions max_sizes;

    max_sizes.max_keccak_blocks = 3;
    max_sizes.max_bytecode = 300;
    max_sizes.max_mpt = 0;
    max_sizes.max_rw = 1000;
    max_sizes.max_copy = 70;
    max_sizes.max_zkevm_rows = 500;
    max_sizes.max_exponentiations = 50;
    max_sizes.max_exp_rows = 500;
    max_sizes.max_state = 500;

    complex_test<field_type>("vmtrace/sp1_block_18884869/", max_sizes);
}

BOOST_AUTO_TEST_CASE(sp1_block_20526624) {
    using field_type = typename algebra::curves::pallas::base_field_type;
    l1_size_restrictions max_sizes;

    max_sizes.max_keccak_blocks = 3;
    max_sizes.max_bytecode = 300;
    max_sizes.max_mpt = 0;
    max_sizes.max_rw = 1000;
    max_sizes.max_copy = 70;
    max_sizes.max_zkevm_rows = 500;
    max_sizes.max_exponentiations = 50;
    max_sizes.max_exp_rows = 500;
    max_sizes.max_state = 500;

    complex_test<field_type>("vmtrace/sp1_block_20526624/", max_sizes);
}

BOOST_AUTO_TEST_CASE(sp1_block_20526626) {
    using field_type = typename algebra::curves::pallas::base_field_type;
    l1_size_restrictions max_sizes;

    max_sizes.max_keccak_blocks = 3;
    max_sizes.max_bytecode = 300;
    max_sizes.max_mpt = 0;
    max_sizes.max_rw = 1000;
    max_sizes.max_copy = 70;
    max_sizes.max_zkevm_rows = 500;
    max_sizes.max_exponentiations = 50;
    max_sizes.max_exp_rows = 500;
    max_sizes.max_state = 500;

    complex_test<field_type>("vmtrace/sp1_block_20526626/", max_sizes);
}

BOOST_AUTO_TEST_CASE(sp1_block_20526627) {
    using field_type = typename algebra::curves::pallas::base_field_type;
    l1_size_restrictions max_sizes;

    max_sizes.max_keccak_blocks = 3;
    max_sizes.max_bytecode = 300;
    max_sizes.max_mpt = 0;
    max_sizes.max_rw = 1000;
    max_sizes.max_copy = 70;
    max_sizes.max_zkevm_rows = 500;
    max_sizes.max_exponentiations = 50;
    max_sizes.max_exp_rows = 500;
    max_sizes.max_state = 500;

    complex_test<field_type>("vmtrace/sp1_block_20526627/", max_sizes);
}

BOOST_AUTO_TEST_CASE(sp1_block_20526628) {
    using field_type = typename algebra::curves::pallas::base_field_type;
    l1_size_restrictions max_sizes;

    max_sizes.max_keccak_blocks = 3;
    max_sizes.max_bytecode = 300;
    max_sizes.max_mpt = 0;
    max_sizes.max_rw = 1000;
    max_sizes.max_copy = 70;
    max_sizes.max_zkevm_rows = 500;
    max_sizes.max_exponentiations = 50;
    max_sizes.max_exp_rows = 500;
    max_sizes.max_state = 500;

    complex_test<field_type>("vmtrace/sp1_block_20526628/", max_sizes);
}

BOOST_AUTO_TEST_CASE(sp1_block_20526629) {
    using field_type = typename algebra::curves::pallas::base_field_type;
    l1_size_restrictions max_sizes;

    max_sizes.max_keccak_blocks = 3;
    max_sizes.max_bytecode = 300;
    max_sizes.max_mpt = 0;
    max_sizes.max_rw = 1000;
    max_sizes.max_copy = 70;
    max_sizes.max_zkevm_rows = 500;
    max_sizes.max_exponentiations = 50;
    max_sizes.max_exp_rows = 500;
    max_sizes.max_state = 500;

    complex_test<field_type>("vmtrace/sp1_block_20526629/", max_sizes);
}

BOOST_AUTO_TEST_CASE(sp1_block_20526630) {
    using field_type = typename algebra::curves::pallas::base_field_type;
    l1_size_restrictions max_sizes;

    max_sizes.max_keccak_blocks = 3;
    max_sizes.max_bytecode = 300;
    max_sizes.max_mpt = 0;
    max_sizes.max_rw = 1000;
    max_sizes.max_copy = 70;
    max_sizes.max_zkevm_rows = 500;
    max_sizes.max_exponentiations = 50;
    max_sizes.max_exp_rows = 500;
    max_sizes.max_state = 500;

    complex_test<field_type>("vmtrace/sp1_block_20526630/", max_sizes);
}

BOOST_AUTO_TEST_CASE(sp1_block_20526631) {
    using field_type = typename algebra::curves::pallas::base_field_type;
    l1_size_restrictions max_sizes;

    max_sizes.max_keccak_blocks = 3;
    max_sizes.max_bytecode = 300;
    max_sizes.max_mpt = 0;
    max_sizes.max_rw = 1000;
    max_sizes.max_copy = 70;
    max_sizes.max_zkevm_rows = 500;
    max_sizes.max_exponentiations = 50;
    max_sizes.max_exp_rows = 500;
    max_sizes.max_state = 500;

    complex_test<field_type>("vmtrace/sp1_block_20526631/", max_sizes);
}

BOOST_AUTO_TEST_CASE(sp1_block_20528708) {
    using field_type = typename algebra::curves::pallas::base_field_type;
    l1_size_restrictions max_sizes;

    max_sizes.max_keccak_blocks = 3;
    max_sizes.max_bytecode = 300;
    max_sizes.max_mpt = 0;
    max_sizes.max_rw = 1000;
    max_sizes.max_copy = 70;
    max_sizes.max_zkevm_rows = 500;
    max_sizes.max_exponentiations = 50;
    max_sizes.max_exp_rows = 500;
    max_sizes.max_state = 500;

    complex_test<field_type>("vmtrace/sp1_block_20528708/", max_sizes);
}

BOOST_AUTO_TEST_CASE(sp1_block_20528709) {
    using field_type = typename algebra::curves::pallas::base_field_type;
    l1_size_restrictions max_sizes;

    max_sizes.max_keccak_blocks = 3;
    max_sizes.max_bytecode = 300;
    max_sizes.max_mpt = 0;
    max_sizes.max_rw = 1000;
    max_sizes.max_copy = 70;
    max_sizes.max_zkevm_rows = 500;
    max_sizes.max_exponentiations = 50;
    max_sizes.max_exp_rows = 500;
    max_sizes.max_state = 500;

    complex_test<field_type>("vmtrace/sp1_block_20528709/", max_sizes);
}

BOOST_AUTO_TEST_CASE(sp1_block_22140743) {
    using field_type = typename algebra::curves::pallas::base_field_type;
    l1_size_restrictions max_sizes;

    max_sizes.max_keccak_blocks = 3;
    max_sizes.max_bytecode = 300;
    max_sizes.max_mpt = 0;
    max_sizes.max_rw = 1000;
    max_sizes.max_copy = 70;
    max_sizes.max_zkevm_rows = 500;
    max_sizes.max_exponentiations = 50;
    max_sizes.max_exp_rows = 500;
    max_sizes.max_state = 500;

    complex_test<field_type>("vmtrace/sp1_block_22140743/", max_sizes);
}

BOOST_AUTO_TEST_SUITE_END()
