#pragma once

#include <algorithm>
#include <array>
#include <charconv>
#include <string>
#include <string_view>
#include <vector>

#include <boost/property_tree/json_parser.hpp>
#include "../opcodes/fixture_bytecode.hpp"
#include <nil/blueprint/zkevm_bbf/input_generators/basic_input_generator.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/opcode_tester.hpp>
#include <nil/blueprint/zkevm_bbf/types/static_call_result.hpp>

namespace execution_key_test {
    using namespace nil::blueprint::bbf;
    using size = std::size_t;
    struct shape {
        std::uint8_t profile;
        size execution_rows = 256, bytecode_rows = 640;

        void check() const {
            if (execution_rows < 32 || execution_rows > 2048 || bytecode_rows < 16 || bytecode_rows > 8192)
                throw std::invalid_argument("Unsupported execution or bytecode capacity");
        }
    };

    inline zkevm_opcode_tester stack_program() {
        zkevm_opcode_tester program;
        program.push_opcode(zkevm_opcode::PUSH1, 0x42u);
        program.push_opcode(zkevm_opcode::DUP1);
        program.push_opcode(zkevm_opcode::SWAP1);
        program.push_opcode(zkevm_opcode::STOP);
        return program;
    }

    inline std::vector<std::uint8_t> hex_bytes(const std::string &text) {
        if (text.size() % 2)
            throw std::invalid_argument("Incomplete byte in reference data");
        std::vector<std::uint8_t> out;
        for (size i = 0; i < text.size(); i += 2) {
            unsigned byte {};
            const auto start = text.data() + i;
            auto [end, ec] = std::from_chars(start, start + 2, byte, 16);
            if (ec != std::errc {} || end != start + 2)
                throw std::invalid_argument("Invalid reference byte");
            out.push_back(byte);
        }
        return out;
    }

    struct call_fixture {
        zkevm_opcode_tester code;
        size gas_limit;
        static_call_result result;
    };

    inline call_fixture read_call(const char *file, std::string_view name) {
        boost::property_tree::ptree fixture;
        boost::property_tree::read_json(std::string(TEST_DATA_DIR) + file, fixture);
        for (const auto &entry : fixture.get_child("cases")) {
            const auto &v = entry.second;
            if (v.get<std::string>("name") != name)
                continue;
            call_fixture f;
            f.gas_limit = fixture.get<size>("gas_limit");
            const auto code = hex_bytes(v.get<std::string>("bytecode"));
            const auto digest = hex_bytes(v.get<std::string>("keccak"));
            const auto address = hex_bytes(fixture.get<std::string>("address"));
            if (digest.size() != f.result.parent_code.keccak.size() || address.size() != f.result.parent_address.size())
                throw std::invalid_argument("Invalid reference code or address length");
            f.code = opcode_fixtures::program(code);
            auto &r = f.result;
            std::copy(address.begin(), address.end(), r.parent_address.begin());
            std::copy(digest.begin(), digest.end(), r.parent_code.keccak.begin());
            r.parent_code.length = code.size();
            r.pc = v.get<size>("pc");
            r.gas_before = v.get<size>("gas_before");
            r.forwarded = v.get<size>("forwarded");
            r.resumed_gas = v.get<size>("resumed_gas");
            r.success = v.get<bool>("success");
            r.return_size = v.get<size>("return_size");
            r.entry_gas = f.gas_limit - 21000;
            r.arguments = hex_bytes(v.get<std::string>("arguments"));
            r.copied = hex_bytes(v.get<std::string>("copied"));
            return f;
        }
        throw std::invalid_argument("Missing reference call");
    }

    struct frame_selection {
        evm_execution_protocol rules;
        zkevm_opcode opcode;
        call_fixture fixture;
    };

    inline frame_selection select_frame(std::string_view name) {
        const bool call = name.starts_with("call-");
        const bool nil = name.ends_with("-nil");
        auto fixture = nil ?
                           read_call("static_call/mcopy-nil.json", call ? "CALL-self-mcopy" : "STATICCALL-self-mcopy") :
                           read_call(call ? "static_call/call-paris.json" : "static_call/paris.json", "self-return");
        return {nil ? evm_execution_protocol::nil_evmpp : evm_execution_protocol::ethereum_paris,
                call ? zkevm_opcode::CALL : zkevm_opcode::STATICCALL, std::move(fixture)};
    }

    template<class Input>
    Input execution_input(const zkevm_basic_input_generator &trace, size challenge) {
        if (!trace.get_execution_status())
            throw std::runtime_error("Reference execution failed");
        Input input {};
        input.rlc_challenge = challenge;
        input.bytecodes = trace.bytecodes();
        input.rw_operations = trace.short_rw_operations();
        input.copy_events = trace.copy_events();
        input.state_operations = trace.state_operations();
        input.zkevm_states = trace.zkevm_states();
        if constexpr (requires { input.keccak_buffers; }) {
            input.keccak_buffers = trace.keccaks();
            input.exponentiations = trace.exponentiations();
        }
        return input;
    }

    template<class Input>
    Input stack_input(size challenge) {
        opcode_tester_block_loader loader(stack_program());
        zkevm_basic_input_generator trace((abstract_block_loader *)&loader);
        return execution_input<Input>(trace, challenge);
    }

    template<class Field, class Input>
    Input frame_input(const frame_selection &frame, size challenge) {
        const auto &f = frame.fixture;
        opcode_tester_block_loader loader(f.code, f.gas_limit);
        zkevm_basic_input_generator trace((abstract_block_loader *)&loader, calldata_copy_offsets::bounded,
                                          exceptional_rollback::empty_only, std::nullopt, frame.rules, frame.opcode);
        auto input = execution_input<Input>(trace, challenge);
        input.timeline = trace.timeline();
        input.call_state_data = trace.call_state_data();
        input.identity_calls = trace.identity_calls();
        input.static_result = f.result.fields<typename Field::value_type>();
        return input;
    }
}    // namespace execution_key_test
