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

#pragma once

#include <algorithm>
#include <array>
#include <iterator>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>

#include <nil/crypto3/algebra/random_element.hpp>

#include <nil/crypto3/hash/algorithm/hash.hpp>
#include <nil/crypto3/hash/keccak.hpp>
#include <nil/crypto3/zk/snark/arithmetization/plonk/params.hpp>

#include <nil/blueprint/zkevm_bbf/util/scoped_profiler.hpp>
#include <nil/blueprint/blueprint/plonk/circuit.hpp>
#include <nil/blueprint/blueprint/plonk/assignment.hpp>

// #include <nil/blueprint/zkevm_bbf/input_generators/opcode_tester.hpp>
// #include <nil/blueprint/zkevm_bbf/input_generators/opcode_tester_input_generator.hpp>

#include <nil/crypto3/zk/snark/systems/plonk/placeholder/prover.hpp>
#include <nil/crypto3/zk/snark/systems/plonk/placeholder/verifier.hpp>
#include <nil/crypto3/zk/snark/systems/plonk/placeholder/params.hpp>
#include <nil/crypto3/zk/snark/systems/plonk/placeholder/preprocessor.hpp>
#include <nil/blueprint/bbf/circuit_builder.hpp>

#include <nil/blueprint/utils/constraint_system_stat.hpp>
#include <boost/algorithm/string.hpp>

#include <boost/log/core.hpp>
#include <boost/log/trivial.hpp>
#include <boost/log/expressions.hpp>
#include <boost/log/sinks/sync_frontend.hpp>
#include <boost/log/sinks/text_ostream_backend.hpp>
#include <boost/log/sources/severity_logger.hpp>
#include <boost/log/sources/record_ostream.hpp>
#include <boost/log/utility/formatting_ostream.hpp>
#include <boost/log/utility/setup/common_attributes.hpp>
#include <boost/log/attributes/value_extraction.hpp>
#include <boost/log/utility/setup/console.hpp>

#include <nil/blueprint/zkevm_bbf/types/hashed_buffers.hpp>
#include <nil/blueprint/zkevm_bbf/types/short_rw_operation.hpp>
#include <nil/blueprint/zkevm_bbf/types/copy_event.hpp>
#include <nil/blueprint/zkevm_bbf/types/zkevm_state.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/debugtt.hpp>
#include <nil/blueprint/zkevm_bbf/input_generators/basic_input_generator.hpp>

#include <nil/blueprint/blueprint/plonk/circuit.hpp>
#include <nil/blueprint/blueprint/plonk/assignment.hpp>

#include <nil/blueprint/zkevm_bbf/big_field/circuits/zkevm.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/circuits/zkevm_wide.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/circuits/rw.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/circuits/state.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/circuits/copy.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/circuits/bytecode.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/circuits/keccak.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/circuits/exp.hpp>

#include <nil/blueprint/zkevm_bbf/small_field/circuits/rw.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/circuits/bytecode.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/circuits/copy.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/circuits/zkevm.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/circuits/state.hpp>

#include "./circuit_test_fixture.hpp"

using namespace nil::crypto3;
using namespace nil::blueprint;
using namespace nil::blueprint::bbf;

class zkEVMDebugTTTestFixture : public CircuitTestFixture {
protected:
    bool empty_machine_run = false;
    bool check_trace = true;
    bool assign = true;
    bool force_incompatibe_circuits_for_field = false;
    std::optional<zkevm_opcode> unsupported_packed_opcode;
    std::optional<zkevm_opcode> unsupported_small_opcode;
    std::optional<zkevm_opcode> expected_memory_fault;

    void expect_execution_rejections(l1_size_restrictions &limits, zkevm_opcode packed, zkevm_opcode small,
                                     std::size_t child_frames) {
        unsupported_packed_opcode = packed;
        unsupported_small_opcode = small;
        limits.max_small_field_call_frames = child_frames;
        limits.max_small_field_read_write_rows = limits.max_rw;
        limits.max_small_field_call_copy_rows = limits.max_copy;
        limits.max_small_field_exponentiation_steps = limits.max_exp_rows;
    }

    template<typename Check>
    void check_execution_rejection(Check check, const std::string &expected) {
        try {
            check();
            BOOST_ERROR("Expected execution rejection: " << expected);
        } catch (const std::invalid_argument &error) {
            BOOST_CHECK_EQUAL(error.what(), expected);
        }
    }

    template<typename Check>
    void check_packed_execution(Check check) {
        if (unsupported_packed_opcode) {
            const auto expected =
                "Unsupported big-field zkEVM opcode " + std::to_string(opcode_to_number(*unsupported_packed_opcode));
            check_execution_rejection(check, expected);
        } else {
            BOOST_CHECK(check());
        }
    }

public:
    zkEVMDebugTTTestFixture() {
        std::size_t argc = boost::unit_test::framework::master_test_suite().argc;
        auto &argv = boost::unit_test::framework::master_test_suite().argv;

        for (std::size_t i = 0; i < argc; i++) {
            std::string arg(argv[i]);
            if (arg == "--empty-machine-run") {
                empty_machine_run = true;
                check_trace = false;
                assign = false;
            }
            if (arg == "--no-check-trace") {
                check_trace = false;
            }
            if (arg == "--no-assign") {
                assign = false;
            }
            if (arg == "--force-incompatible-circuits-for-field") {
                force_incompatibe_circuits_for_field = true;
            }
        }
    }

    void setup(std::string path) {
        BOOST_LOG_TRIVIAL(info) << "Setup for path: " << path;
        if (empty_machine_run) {
            debugtt_block_loader loader(path);
            nil::blueprint::bbf::zkevm_basic_evm evm((abstract_block_loader *)(&loader));
            evm.execute_blocks();
            BOOST_REQUIRE(evm.get_execution_status());
        }

        if (check_trace) {
            debugtt_block_loader loader(path);
            debugtt_trace_checker trace_checker(&loader);
            BOOST_REQUIRE(trace_checker.get_execution_status());
        }
    }

    nil::blueprint::bbf::zkevm_basic_input_generator load_circuit_inputs(std::string path) {
        debugtt_block_loader loader(path);
        auto circuit_inputs = nil::blueprint::bbf::zkevm_basic_input_generator((abstract_block_loader *)(&loader));
        BOOST_LOG_TRIVIAL(trace) << circuit_inputs.print_statistics();
        BOOST_REQUIRE(circuit_inputs.get_execution_status());
        if (expected_memory_fault) {
            std::vector<zkevm_word_type> offsets;
            for (const auto &step : circuit_inputs.zkevm_states()) {
                if (step.opcode() == opcode_to_number(*expected_memory_fault))
                    offsets.push_back(step.stack_top());
            }
            const std::array<zkevm_word_type, 7> expected {
                0x3fffdf, 0x3fffe0, 0x3ffffe, 0x3fffff, 0x400000, zkevm_word_type(0xff) << 248, ~zkevm_word_type(0)};
            BOOST_CHECK_EQUAL_COLLECTIONS(offsets.begin(), offsets.end(), expected.begin(), expected.end());
        }
        return circuit_inputs;
    }

    template<typename FieldType>
    void test_big_keccak_circuit(const nil::blueprint::bbf::zkevm_basic_input_generator &circuit_inputs,
                                 const l1_size_restrictions &s) {
        using SmallFieldType = typename FieldType::small_subfield;
        const std::string keccak_circuit = "keccak";
        if (should_run_circuit(keccak_circuit)) {
            typename nil::blueprint::bbf::zkevm_big_field::zkevm_keccak<
                FieldType, nil::blueprint::bbf::GenerationStage::assignment>::input_type keccak_assignment_input;
            keccak_assignment_input.rlc_challenge = 7;
            keccak_assignment_input.private_input = circuit_inputs.keccaks();
            bool result = test_bbf_component<FieldType, nil::blueprint::bbf::zkevm_big_field::zkevm_keccak>(
                "keccak", {7}, keccak_assignment_input, s.max_keccak_blocks);
            BOOST_CHECK(result);
        }
    }

    template<typename FieldType>
    void test_big_exp_circuit(const nil::blueprint::bbf::zkevm_basic_input_generator &circuit_inputs,
                              const l1_size_restrictions &s) {
        using SmallFieldType = typename FieldType::small_subfield;
        const std::string exp_circuit = "exp";
        if (should_run_circuit(exp_circuit)) {
            BOOST_LOG_TRIVIAL(info) << std::endl << "circuit '" << exp_circuit << "'";
            typename zkevm_big_field::exponentiation<SmallFieldType, GenerationStage::assignment>::input_type
                exp_assignment_input = circuit_inputs.exponentiations();
            bool result = test_bbf_component<FieldType, nil::blueprint::bbf::zkevm_big_field::exponentiation>(
                "exp", {}, exp_assignment_input, s.max_exp_rows, s.max_exponentiations);
            BOOST_CHECK(result);
        }
    }

    template<typename FieldType>
    void test_big_bytecode_circuit(const nil::blueprint::bbf::zkevm_basic_input_generator &circuit_inputs,
                                   const l1_size_restrictions &s) {
        using SmallFieldType = typename FieldType::small_subfield;
        const std::string bytecode_circuit = "bytecode";
        if (should_run_circuit(bytecode_circuit)) {
            BOOST_LOG_TRIVIAL(info) << std::endl << "circuit '" << bytecode_circuit << "'";
            typename zkevm_big_field::bytecode<SmallFieldType, GenerationStage::assignment>::input_type
                bytecode_assignment_input;
            bytecode_assignment_input.rlc_challenge = 7;
            bytecode_assignment_input.bytecodes = circuit_inputs.bytecodes();
            bytecode_assignment_input.keccak_buffers = circuit_inputs.keccaks();

            bool result = test_bbf_component<FieldType, nil::blueprint::bbf::zkevm_big_field::bytecode>(
                "bytecode", {7}, bytecode_assignment_input, s.max_bytecode, s.max_keccak_blocks);
            BOOST_CHECK(result);
        }
    }

    template<typename FieldType>
    void test_big_rw_circuit(const nil::blueprint::bbf::zkevm_basic_input_generator &circuit_inputs,
                             const l1_size_restrictions &s) {
        using SmallFieldType = typename FieldType::small_subfield;
        const std::string rw_circuit = "rw";
        if (should_run_circuit(rw_circuit)) {
            BOOST_LOG_TRIVIAL(info) << std::endl << "circuit '" << rw_circuit << "'";
            typename zkevm_big_field::rw<SmallFieldType, GenerationStage::assignment>::input_type rw_assignment_input;
            rw_assignment_input.rw_trace = circuit_inputs.short_rw_operations();
            rw_assignment_input.timeline = circuit_inputs.timeline();
            rw_assignment_input.state_trace = circuit_inputs.state_operations();

            bool result = test_bbf_component<FieldType, nil::blueprint::bbf::zkevm_big_field::rw>(
                "rw", {}, rw_assignment_input, s.max_rw, s.max_state);
            BOOST_CHECK(result);
        }
    }

    template<typename FieldType>
    void test_big_state_circuit(const nil::blueprint::bbf::zkevm_basic_input_generator &circuit_inputs,
                                const l1_size_restrictions &s) {
        using SmallFieldType = typename FieldType::small_subfield;
        const std::string state_circuit = "state";
        if (should_run_circuit(state_circuit)) {
            BOOST_LOG_TRIVIAL(info) << std::endl << "circuit '" << state_circuit << "'";
            typename zkevm_big_field::state_transition<SmallFieldType, GenerationStage::assignment>::input_type
                state_assignment_input;
            state_assignment_input.state_trace = circuit_inputs.state_operations();
            state_assignment_input.call_state_data = circuit_inputs.call_state_data();

            bool result = test_bbf_component<FieldType, nil::blueprint::bbf::zkevm_big_field::state_transition>(
                "state", {}, state_assignment_input, s.max_state);
            BOOST_CHECK(result);
        }
    }

    template<typename FieldType>
    void test_big_copy_circuit(const nil::blueprint::bbf::zkevm_basic_input_generator &circuit_inputs,
                               const l1_size_restrictions &s) {
        using SmallFieldType = typename FieldType::small_subfield;
        const std::string copy_circuit = "copy";
        if (should_run_circuit(copy_circuit)) {
            BOOST_LOG_TRIVIAL(info) << "circuit '" << copy_circuit << "'";
            typename zkevm_big_field::copy<SmallFieldType, GenerationStage::assignment>::input_type
                copy_assignment_input;
            copy_assignment_input.rlc_challenge = 7;
            copy_assignment_input.bytecodes = circuit_inputs.bytecodes();
            copy_assignment_input.keccak_buffers = circuit_inputs.keccaks();
            copy_assignment_input.rw_operations = circuit_inputs.short_rw_operations();
            copy_assignment_input.copy_events = circuit_inputs.copy_events();

            bool result = test_bbf_component<FieldType, nil::blueprint::bbf::zkevm_big_field::copy>(
                "copy", {7}, copy_assignment_input, s.max_copy, s.max_rw, s.max_keccak_blocks, s.max_bytecode);
            BOOST_CHECK(result);
        }
    }

    template<typename FieldType>
    void test_big_zkevm_circuit(const nil::blueprint::bbf::zkevm_basic_input_generator &circuit_inputs,
                                const l1_size_restrictions &s) {
        using SmallFieldType = typename FieldType::small_subfield;
        const std::string zkevm_circuit = "zkevm";
        if (should_run_circuit(zkevm_circuit)) {
            BOOST_LOG_TRIVIAL(info) << "circuit '" << zkevm_circuit << "'";
            typename zkevm_big_field::zkevm<SmallFieldType, GenerationStage::assignment>::input_type
                zkevm_assignment_input;
            zkevm_assignment_input.rlc_challenge = 7;
            zkevm_assignment_input.bytecodes = circuit_inputs.bytecodes();
            zkevm_assignment_input.keccak_buffers = circuit_inputs.keccaks();
            zkevm_assignment_input.rw_operations = circuit_inputs.short_rw_operations();
            zkevm_assignment_input.copy_events = circuit_inputs.copy_events();
            zkevm_assignment_input.zkevm_states = circuit_inputs.zkevm_states();
            zkevm_assignment_input.exponentiations = circuit_inputs.exponentiations();
            zkevm_assignment_input.state_operations = circuit_inputs.state_operations();

            check_packed_execution([&] {
                return test_bbf_component<FieldType, zkevm_big_field::zkevm>(
                    "zkevm", {}, zkevm_assignment_input, s.max_zkevm_rows, s.max_copy, s.max_rw, s.max_exponentiations,
                    s.max_bytecode, s.max_state);
            });
        }
    }

    template<typename FieldType>
    void test_big_zkevm_wide_circuit(const nil::blueprint::bbf::zkevm_basic_input_generator &circuit_inputs,
                                     const l1_size_restrictions &s) {
        using SmallFieldType = typename FieldType::small_subfield;
        const std::string zkevm_wide_circuit = "zkevm-wide";
        if (should_run_circuit(zkevm_wide_circuit)) {
            BOOST_LOG_TRIVIAL(info) << "circuit '" << zkevm_wide_circuit << "'";
            typename zkevm_big_field::zkevm_wide<SmallFieldType, GenerationStage::assignment>::input_type
                zkevm_wide_assignment_input;
            zkevm_wide_assignment_input.rlc_challenge = 7;
            zkevm_wide_assignment_input.bytecodes = circuit_inputs.bytecodes();
            zkevm_wide_assignment_input.keccak_buffers = circuit_inputs.keccaks();
            zkevm_wide_assignment_input.rw_operations = circuit_inputs.short_rw_operations();
            zkevm_wide_assignment_input.copy_events = circuit_inputs.copy_events();
            zkevm_wide_assignment_input.zkevm_states = circuit_inputs.zkevm_states();
            zkevm_wide_assignment_input.exponentiations = circuit_inputs.exponentiations();
            zkevm_wide_assignment_input.state_operations = circuit_inputs.state_operations();

            check_packed_execution([&] {
                return test_bbf_component<FieldType, zkevm_big_field::zkevm_wide>(
                    "zkevm_wide", {}, zkevm_wide_assignment_input, s.max_zkevm_rows, s.max_copy, s.max_rw,
                    s.max_exponentiations, s.max_bytecode, s.max_state);
            });
        }
    }

    template<typename FieldType>
    void test_small_rw_circuit(const nil::blueprint::bbf::zkevm_basic_input_generator &circuit_inputs,
                               const l1_size_restrictions &s) {
        using SmallFieldType = typename FieldType::small_subfield;
        const std::string small_rw_circuit = "rw-s";
        if (should_run_circuit(small_rw_circuit)) {
            BOOST_LOG_TRIVIAL(info) << std::endl << "circuit '" << small_rw_circuit << "'";
            typename zkevm_small_field::rw<SmallFieldType, GenerationStage::assignment>::input_type rw_assignment_input;
            rw_assignment_input.rw_trace = circuit_inputs.short_rw_operations();
            rw_assignment_input.timeline = circuit_inputs.timeline();
            rw_assignment_input.state_trace = circuit_inputs.state_operations();

            bool result = test_bbf_component<SmallFieldType, nil::blueprint::bbf::zkevm_small_field::rw>(
                "rw-s", {}, rw_assignment_input, s.max_zkevm_small_field_rows, s.instances_rw_8, s.instances_rw_256,
                s.max_state);
            BOOST_CHECK(result);
        }
    }

    template<typename FieldType>
    void test_small_bytecode_circuit(const nil::blueprint::bbf::zkevm_basic_input_generator &circuit_inputs,
                                     const l1_size_restrictions &s) {
        using SmallFieldType = typename FieldType::small_subfield;
        const std::string small_bytecode_circuit = "bytecode-s";
        if (should_run_circuit(small_bytecode_circuit)) {
            BOOST_LOG_TRIVIAL(info) << std::endl << "circuit '" << small_bytecode_circuit << "'";
            typename zkevm_small_field::bytecode<SmallFieldType, GenerationStage::assignment>::input_type
                bytecode_assignment_input;
            bytecode_assignment_input.rlc_challenge = 7;
            bytecode_assignment_input.bytecodes = circuit_inputs.bytecodes();
            bytecode_assignment_input.keccak_buffers = circuit_inputs.keccaks();

            bool result = test_bbf_component<FieldType, nil::blueprint::bbf::zkevm_small_field::bytecode>(
                "bytecode-s", {7}, bytecode_assignment_input, s.max_bytecode, s.max_keccak_blocks,
                s.max_bytecodes_amount);
            BOOST_CHECK(result);
        }
    }

    template<typename FieldType>
    void test_small_zkevm_circuit(const nil::blueprint::bbf::zkevm_basic_input_generator &circuit_inputs,
                                  const l1_size_restrictions &s) {
        using SmallFieldType = typename FieldType::small_subfield;
        const std::string zkevm_s_circuit = "zkevm-s";
        if (should_run_circuit(zkevm_s_circuit)) {
            BOOST_LOG_TRIVIAL(info) << "circuit '" << zkevm_s_circuit << "'";
            typename zkevm_small_field::zkevm<SmallFieldType, GenerationStage::assignment>::input_type
                zkevm_assignment_input;
            zkevm_assignment_input.rlc_challenge = 7;
            zkevm_assignment_input.bytecodes = circuit_inputs.bytecodes();
            // zkevm_assignment_input.keccak_buffers = circuit_inputs.keccaks();
            zkevm_assignment_input.rw_operations = circuit_inputs.short_rw_operations();
            zkevm_assignment_input.copy_events = circuit_inputs.copy_events();
            zkevm_assignment_input.zkevm_states = circuit_inputs.zkevm_states();
            zkevm_assignment_input.state_operations = circuit_inputs.state_operations();
            if (s.max_small_field_read_write_rows != 0) {
                zkevm_assignment_input.timeline = circuit_inputs.timeline();
                zkevm_assignment_input.call_state_data = circuit_inputs.call_state_data();
            }

            const auto execute = [&] {
                return test_bbf_component<SmallFieldType, zkevm_small_field::zkevm>(
                    "zkevm-s", {}, zkevm_assignment_input, s.max_zkevm_small_field_rows, s.max_copy_events,
                    s.instances_rw_8, s.instances_rw_256, s.max_exponentiations, s.max_bytecode, s.max_state,
                    s.max_small_field_exponentiation_steps, s.max_small_field_read_write_rows,
                    zkevm_small_field::call_frame_limits {.frames = s.max_small_field_call_frames,
                                                          .copy_rows = s.max_small_field_call_copy_rows,
                                                          .prove_memory_oog = s.prove_small_field_memory_oog});
            };
            if (unsupported_small_opcode) {
                const auto opcode = opcode_to_number(*unsupported_small_opcode);
                const auto &steps = zkevm_assignment_input.zkevm_states;
                const auto step = std::find_if(steps.begin(), steps.end(),
                                               [opcode](const auto &state) { return state.opcode() == opcode; });
                BOOST_REQUIRE(step != steps.end());
                std::ostringstream message;
                if (*unsupported_small_opcode == zkevm_opcode::DELEGATECALL) {
                    // The frame validator reaches the unimplemented DELEGATECALL's return before opcode assignment.
                    message << "CALL frames must close in stack order";
                } else {
                    message << "Unsupported small-field zkEVM opcode 0x" << std::hex << opcode << std::dec
                            << " at trace step " << std::distance(steps.begin(), step);
                }
                check_execution_rejection(execute, message.str());
            } else {
                BOOST_CHECK(execute());
            }
        }
    }

    template<typename FieldType>
    void test_small_copy_circuit(const nil::blueprint::bbf::zkevm_basic_input_generator &circuit_inputs,
                                 const l1_size_restrictions &s) {
        using SmallFieldType = typename FieldType::small_subfield;

        const std::string copy_s_circuit = "copy-s";
        if (should_run_circuit(copy_s_circuit)) {
            BOOST_LOG_TRIVIAL(info) << "circuit '" << copy_s_circuit << "'";
            typename zkevm_small_field::copy<SmallFieldType, GenerationStage::assignment>::input_type
                copy_assignment_input;
            copy_assignment_input.rlc_challenge = 7;
            copy_assignment_input.bytecodes = circuit_inputs.bytecodes();
            copy_assignment_input.keccak_buffers = circuit_inputs.keccaks();
            copy_assignment_input.rw_operations = circuit_inputs.short_rw_operations();
            copy_assignment_input.copy_events = circuit_inputs.copy_events();

            bool result = test_bbf_component<SmallFieldType, nil::blueprint::bbf::zkevm_small_field::copy>(
                "copy-s", {7}, copy_assignment_input, s.max_copy_events, s.max_copy_small_field_rows, s.instances_copy,
                s.max_rw, s.instances_rw_8, s.max_keccak_blocks, s.max_bytecode);
            BOOST_CHECK(result);
        }
    }

    template<typename FieldType>
    void test_small_state_circuit(const nil::blueprint::bbf::zkevm_basic_input_generator &circuit_inputs,
                                  const l1_size_restrictions &s) {
        using SmallFieldType = typename FieldType::small_subfield;
        const std::string state_circuit = "state-s";
        if (should_run_circuit(state_circuit)) {
            BOOST_LOG_TRIVIAL(info) << std::endl << "circuit '" << state_circuit << "'";
            typename zkevm_small_field::state_transition<SmallFieldType, GenerationStage::assignment>::input_type
                state_assignment_input;
            state_assignment_input.state_trace = circuit_inputs.state_operations();
            state_assignment_input.call_state_data = circuit_inputs.call_state_data();

            bool result = test_bbf_component<FieldType, nil::blueprint::bbf::zkevm_small_field::state_transition>(
                "state-s", {}, state_assignment_input, s.max_state);
            BOOST_CHECK(result);
        }
    }

    template<typename BigFieldType, typename SmallFieldType>
    void complex_test(std::string path, const l1_size_restrictions &max_sizes) {
        setup(path);
        if (!assign)
            return;
        auto circuit_inputs = std::move(load_circuit_inputs(path));

        l1_size_restrictions s = max_sizes;
        s.max_copy_small_field_rows =
            max_sizes.max_copy_small_field_rows == 0 ? max_sizes.max_copy : max_sizes.max_copy_small_field_rows;
        s.max_zkevm_small_field_rows =
            max_sizes.max_zkevm_small_field_rows == 0 ? max_sizes.max_zkevm_rows : max_sizes.max_zkevm_small_field_rows;

        test_big_keccak_circuit<BigFieldType>(circuit_inputs, s);
        test_big_exp_circuit<BigFieldType>(circuit_inputs, s);
        test_big_bytecode_circuit<BigFieldType>(circuit_inputs, s);
        test_big_rw_circuit<BigFieldType>(circuit_inputs, s);
        test_big_state_circuit<BigFieldType>(circuit_inputs, s);
        test_big_copy_circuit<BigFieldType>(circuit_inputs, s);
        test_big_zkevm_circuit<BigFieldType>(circuit_inputs, s);
        test_big_zkevm_wide_circuit<BigFieldType>(circuit_inputs, s);
        test_small_rw_circuit<SmallFieldType>(circuit_inputs, s);
        test_small_bytecode_circuit<SmallFieldType>(circuit_inputs, s);
        test_small_zkevm_circuit<SmallFieldType>(circuit_inputs, s);
        test_small_copy_circuit<SmallFieldType>(circuit_inputs, s);
        test_small_state_circuit<SmallFieldType>(circuit_inputs, s);
    }

    template<typename FieldType>
    void complex_test(std::string path, const l1_size_restrictions &max_sizes) {
        using SmallFieldType = typename FieldType::small_subfield;
        constexpr bool BIG_FIELD = SmallFieldType::modulus_bits >= 250;

        setup(path);
        if (!assign)
            return;
        auto circuit_inputs = std::move(load_circuit_inputs(path));

        l1_size_restrictions s = max_sizes;
        s.max_copy_small_field_rows =
            max_sizes.max_copy_small_field_rows == 0 ? max_sizes.max_copy : max_sizes.max_copy_small_field_rows;
        s.max_zkevm_small_field_rows =
            max_sizes.max_zkevm_small_field_rows == 0 ? max_sizes.max_zkevm_rows : max_sizes.max_zkevm_small_field_rows;

        if constexpr (BIG_FIELD) {
            // This circuit uses big constants, so it cannot be built with small fields
            test_big_keccak_circuit<FieldType>(circuit_inputs, s);
        }
        if (BIG_FIELD || force_incompatibe_circuits_for_field) {
            test_big_exp_circuit<FieldType>(circuit_inputs, s);
            test_big_bytecode_circuit<FieldType>(circuit_inputs, s);
            test_big_rw_circuit<FieldType>(circuit_inputs, s);
            test_big_state_circuit<FieldType>(circuit_inputs, s);
            test_big_copy_circuit<FieldType>(circuit_inputs, s);
            // The execution circuits use packed operands that require a large base field.
            if constexpr (BIG_FIELD) {
                test_big_zkevm_circuit<FieldType>(circuit_inputs, s);
                test_big_zkevm_wide_circuit<FieldType>(circuit_inputs, s);
            } else {
                BOOST_REQUIRE_MESSAGE(!should_run_circuit("zkevm") && !should_run_circuit("zkevm-wide"),
                                      "Packed execution circuits require a large base field");
            }
        }

        test_small_rw_circuit<FieldType>(circuit_inputs, s);
        test_small_bytecode_circuit<FieldType>(circuit_inputs, s);
        test_small_zkevm_circuit<FieldType>(circuit_inputs, s);
        test_small_copy_circuit<FieldType>(circuit_inputs, s);
        test_small_state_circuit<FieldType>(circuit_inputs, s);
    }
};
