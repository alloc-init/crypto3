#define BOOST_TEST_MODULE blueprint_zkevm_bbf_opcodes_exceptional_halt

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <map>
#include <set>
#include <stdexcept>
#include <tuple>
#include <utility>
#include <vector>

#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/fields/arithmetic_params/babybear.hpp>
#include <nil/crypto3/algebra/fields/babybear/base_field.hpp>
#include <nil/blueprint/bbf/circuit_builder.hpp>
#include <nil/blueprint/zkevm_bbf/input_generators/basic_input_generator.hpp>
#include <nil/blueprint/zkevm_bbf/input_generators/opcode_tester.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/circuits/state.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/circuits/zkevm.hpp>
#include "../circuit_test_fixture.hpp"

namespace {
    using nil::blueprint::zkevm_word_type;
    using namespace nil::blueprint::bbf;
    using field_type = nil::crypto3::algebra::fields::babybear;
    using zkevm_circuit = zkevm_small_field::zkevm<field_type, GenerationStage::assignment>;

    struct child_program {
        std::vector<std::uint8_t> bytecode;
        std::size_t gas;
        zkevm_word_type slot_zero = 0;
    };

    class nested_call_loader : public abstract_block_loader {
        std::map<zkevm_word_type, zkevm_account> accounts;
        std::set<zkevm_word_type> existing;
        bool pending_block = true;
        std::size_t tx_gas = 500000;
        static constexpr std::size_t sender = 0x100;
        static constexpr std::size_t caller = 0x101;

        void add_account(std::size_t address, const std::vector<std::uint8_t> &bytecode) {
            auto &account = accounts[address];
            account.address = address;
            account.bytecode = bytecode;
            account.code_hash = nil::blueprint::bbf::zkevm_keccak_hash(bytecode);
            existing.insert(address);
        }

    public:
        explicit nested_call_loader(const std::vector<child_program> &children) {
            add_account(sender, {});
            accounts.at(sender).balance = 1u << 25;

            zkevm_opcode_tester parent;
            for (std::size_t i = 0; i < children.size(); ++i) {
                const std::size_t child = 0x200 + i;
                add_account(child, children[i].bytecode);
                if (children[i].slot_zero != 0) {
                    accounts.at(child).storage[0] = children[i].slot_zero;
                }
                for (std::size_t j = 0; j < 5; ++j) {
                    parent.push_opcode(zkevm_opcode::PUSH0);
                }
                parent.push_opcode(zkevm_opcode::PUSH2, child);
                parent.push_opcode(zkevm_opcode::PUSH2, children[i].gas);
                parent.push_opcode(zkevm_opcode::CALL);
            }
            parent.push_opcode(zkevm_opcode::STOP);
            add_account(caller, parent.get_bytecode());
        }

        nested_call_loader(const std::vector<std::uint8_t> &root_code, std::size_t gas) :
            nested_call_loader(std::vector<child_program> {}) {
            add_account(caller, root_code);
            tx_gas = gas;
        }

        zkevm_block load_block() override {
            pending_block = false;
            zkevm_block block {};
            block.number = 1;
            block.tx_amount = 1;
            return block;
        }

        auto load_transaction(std::size_t) -> std::tuple<zkevm_transaction, std::map<zkevm_word_type, zkevm_account>,
                                                         std::set<zkevm_word_type>> override {
            zkevm_transaction tx {};
            tx.from = sender;
            tx.to = caller;
            tx.gas = tx_gas;
            return {tx, accounts, existing};
        }

        bool are_there_more_blocks() override {
            return pending_block;
        }

        auto compute_precompile(zkevm_word_type, std::vector<std::uint8_t>)
            -> std::tuple<zkevm_word_type, std::size_t, std::vector<std::uint8_t>> override {
            throw std::logic_error("Unexpected precompile in exceptional halt fixture");
        }
    };

    zkevm_circuit::input_type circuit_input(const zkevm_basic_input_generator &trace) {
        zkevm_circuit::input_type input {};
        input.rlc_challenge = 7;
        input.bytecodes = trace.bytecodes();
        input.rw_operations = trace.short_rw_operations();
        input.copy_events = trace.copy_events();
        input.timeline = trace.timeline();
        input.zkevm_states = trace.zkevm_states();
        input.state_operations = trace.state_operations();
        input.call_state_data = trace.call_state_data();
        return input;
    }

    // Change the transaction-original value throughout one frame, including the opcode's own
    // storage lookup. The enclosing frame and transaction-entry snapshot stay authoritative.
    void change_frame_slot_original(zkevm_circuit::input_type &input, std::size_t call_id, zkevm_word_type original) {
        struct changed_original : zkevm_state {
            changed_original(const zkevm_state &step, zkevm_word_type value) : zkevm_state(step) {
                word_fields[zkevm_state_word_field::initial_storage_value] = value;
            }
        };
        bool changed_step = false, changed_row = false;
        for (auto &step : input.zkevm_states) {
            if (step.call_id() == call_id && (step.opcode() == opcode_to_number(zkevm_opcode::SSTORE) ||
                                              step.opcode() == opcode_to_number(zkevm_opcode::error_sstore))) {
                BOOST_REQUIRE_EQUAL(step.stack_top(), 0u);
                step = changed_original(step, original);
                changed_step = true;
            }
        }
        for (auto &row : input.state_operations) {
            if (row.id == call_id && row.op == rw_operation_type::state && row.storage_key == 0) {
                row.initial_value = original;
                changed_row = true;
            }
        }
        BOOST_REQUIRE(changed_step && changed_row);
    }
}    // namespace

BOOST_AUTO_TEST_CASE(nested_exceptional_halts_bind_their_bytecode_and_outcome) {
    nested_call_loader loader({
        {{0x60, 0x2a, 0x00}, 2},     // PUSH1 is one gas short.
        {{0x60, 0x2a, 0xfe}, 20},    // INVALID after a successful PUSH1.
        {{0x5f, 0x01}, 10},          // ADD has only one stack item.
        {{0x60, 0x2a, 0x00}, 3},     // Exact gas for PUSH1 and STOP.
    });
    zkevm_basic_input_generator trace(&loader);
    BOOST_REQUIRE(trace.get_execution_status());
    auto input = circuit_input(trace);

    const std::array expected_faults = {zkevm_opcode::error_gas, zkevm_opcode::INVALID, zkevm_opcode::error_stack};
    const std::array<std::size_t, 3> expected_pc = {0, 2, 1};
    const std::array<std::size_t, 3> expected_stack = {0, 1, 1};
    const std::array<std::size_t, 3> expected_gas = {2, 17, 8};
    std::size_t fault_count = 0;
    std::size_t child_count = 0;
    std::size_t gas_fault = input.zkevm_states.size();
    for (std::size_t i = 0; i < input.zkevm_states.size(); ++i) {
        const auto &step = input.zkevm_states[i];
        const auto opcode = opcode_from_number(step.opcode());
        if (opcode == zkevm_opcode::error_gas || opcode == zkevm_opcode::error_stack ||
            opcode == zkevm_opcode::INVALID) {
            BOOST_REQUIRE_LT(fault_count, expected_faults.size());
            BOOST_CHECK_EQUAL(opcode, expected_faults[fault_count]);
            BOOST_CHECK_EQUAL(step.pc(), expected_pc[fault_count]);
            BOOST_CHECK_EQUAL(step.stack_size(), expected_stack[fault_count]);
            BOOST_CHECK_EQUAL(step.gas(), expected_gas[fault_count]);
            const auto &successor = input.zkevm_states.at(i + 1);
            BOOST_CHECK_EQUAL(successor.opcode(), opcode_to_number(zkevm_opcode::end_call));
            BOOST_CHECK_EQUAL(successor.call_id(), step.call_id());
            BOOST_CHECK_EQUAL(successor.pc(), step.pc());
            BOOST_CHECK_EQUAL(successor.stack_size(), step.stack_size());
            BOOST_CHECK_EQUAL(successor.memory_size(), step.memory_size());
            BOOST_CHECK_EQUAL(successor.gas(), 0);
            BOOST_CHECK_EQUAL(successor.rw_counter(), step.rw_counter());
            if (opcode == zkevm_opcode::error_gas) {
                gas_fault = i;
            }
            ++fault_count;
        }
        if (opcode == zkevm_opcode::end_call) {
            const auto status =
                std::find_if(input.rw_operations.begin(), input.rw_operations.end(), [&](const auto &rw) {
                    return rw.op == rw_operation_type::call_context && rw.id == step.call_id() && !rw.is_write &&
                           rw.address == std::size_t(call_context_field::call_status);
                });
            BOOST_REQUIRE(status != input.rw_operations.end());
            const bool succeeds = child_count == expected_faults.size();
            BOOST_CHECK_EQUAL(status->value, zkevm_word_type(succeeds));
            ++child_count;
        }
    }
    BOOST_REQUIRE_EQUAL(fault_count, 3);
    BOOST_REQUIRE_EQUAL(child_count, 4);
    BOOST_REQUIRE_LT(gas_fault, input.zkevm_states.size());

    using size = std::size_t;
    circuit_builder<field_type, zkevm_small_field::zkevm, size, size, size, size, size, size, size, size, size,
                    zkevm_small_field::call_frame_limits>
        builder(320, 32, 3, 2, 0, 128, 128, 0, 512, {.frames = 4});
    const auto [assignment, component, description] = builder.assign(input);
    BOOST_REQUIRE(builder.is_satisfied(assignment));

    const auto &honest = input.zkevm_states[gas_fault];
    zkevm_state wrong_byte(honest.call_id(), honest.bytecode_hash(), honest.pc(), honest.opcode(), honest.stack_size(),
                           honest.memory_size(), honest.gas(), honest.rw_counter());
    wrong_byte.load_size_t_field(zkevm_state_size_t_field::depth, honest.depth());
    wrong_byte.load_word_field(zkevm_state_word_field::additional_input, opcode_to_number(zkevm_opcode::PUSH2));
    input.zkevm_states[gas_fault] = std::move(wrong_byte);
    const auto [invalid_assignment, invalid_component, invalid_description] = builder.assign(input);
    BOOST_CHECK(!builder.is_satisfied(invalid_assignment));
}

BOOST_AUTO_TEST_CASE(root_exceptional_halts_end_the_transaction) {
    using size = std::size_t;
    circuit_builder<field_type, zkevm_small_field::zkevm, size, size, size, size, size, size, size, size, size> builder(
        40, 4, 3, 2, 0, 16, 24, 0, 40);
    for (const auto &[code, gas, reason] : std::vector<std::tuple<std::vector<std::uint8_t>, size, zkevm_opcode>> {
             {{0x60, 0x2a}, 21002, zkevm_opcode::error_gas},
             {{0x5f, 0x01}, 21020, zkevm_opcode::error_stack},
             {{0x60, 0x2a, 0xfe}, 21020, zkevm_opcode::INVALID}}) {
        nested_call_loader loader(code, gas);
        zkevm_basic_input_generator trace(&loader);
        BOOST_REQUIRE(trace.get_execution_status());
        const auto input = circuit_input(trace);
        const auto fault = std::find_if(input.zkevm_states.begin(), input.zkevm_states.end(),
                                        [&](const auto &step) { return step.opcode() == opcode_to_number(reason); });
        BOOST_REQUIRE(fault != input.zkevm_states.end());
        BOOST_REQUIRE(std::next(fault) != input.zkevm_states.end());
        const auto &end = *std::next(fault);
        BOOST_REQUIRE_EQUAL(fault->depth(), 2u);
        BOOST_CHECK_EQUAL(end.opcode(), opcode_to_number(zkevm_opcode::end_transaction));
        BOOST_CHECK_EQUAL(end.call_id(), fault->call_id());
        BOOST_CHECK_EQUAL(end.rw_counter(), fault->rw_counter());
        BOOST_CHECK_EQUAL(end.gas(), 0u);
        BOOST_CHECK_EQUAL(end.stack_size(), 0u);
        BOOST_CHECK_EQUAL(end.pc(), 0u);
        auto [assignment, component, description] = builder.assign(input);
        BOOST_REQUIRE(builder.is_satisfied(assignment, {.thread_pool_size = 2}));
    }
}

BOOST_AUTO_TEST_CASE(exp_gas_boundary_authenticates_the_exponent_before_unwinding) {
    using size = std::size_t;
    circuit_builder<field_type, zkevm_small_field::zkevm, size, size, size, size, size, size, size, size, size> builder(
        64, 4, 3, 2, 1, 80, 32, 9, 64);
    for (const auto &[exponent, remaining, fault] :
         std::vector<std::tuple<zkevm_word_type, size, bool>> {{0, 9, true},
                                                               {0, 10, false},
                                                               {1, 59, true},
                                                               {255, 60, false},
                                                               {256, 109, true},
                                                               {256, 110, false},
                                                               {zkevm_word_type(1) << 255, 1609, true}}) {
        zkevm_opcode_tester code;
        code.push_opcode(zkevm_opcode::PUSH32, exponent);
        code.push_opcode(zkevm_opcode::PUSH1, 3u);
        code.push_opcode(zkevm_opcode::EXP);
        code.push_opcode(zkevm_opcode::STOP);
        nested_call_loader loader(code.get_bytecode(), 21000 + 6 + remaining);
        zkevm_basic_input_generator trace(&loader);
        BOOST_REQUIRE(trace.get_execution_status());
        auto input = circuit_input(trace);
        const auto opcode = opcode_to_number(fault ? zkevm_opcode::error_exp : zkevm_opcode::EXP);
        const auto step = std::find_if(input.zkevm_states.begin(), input.zkevm_states.end(),
                                       [&](const auto &s) { return s.opcode() == opcode; });
        BOOST_REQUIRE(step != input.zkevm_states.end());
        const auto &next = *std::next(step);
        BOOST_CHECK_EQUAL(next.opcode(), opcode_to_number(fault ? zkevm_opcode::end_transaction : zkevm_opcode::STOP));
        BOOST_CHECK_EQUAL(next.rw_counter() - step->rw_counter(), fault ? 2 : 3);
        BOOST_CHECK_EQUAL(next.gas(), 0u);
        auto [assignment, component, description] = builder.assign(input);
        BOOST_REQUIRE(builder.is_satisfied(assignment, {.thread_pool_size = 2}));

        if (fault && exponent == 256) {
            const auto read = std::find_if(input.rw_operations.begin(), input.rw_operations.end(), [&](const auto &rw) {
                return rw.op == rw_operation_type::stack && !rw.is_write && rw.id == step->call_id() &&
                       rw.rw_counter == step->rw_counter() + 1;
            });
            BOOST_REQUIRE(read != input.rw_operations.end());
            read->value = 1;
            auto [invalid, forged, invalid_description] = builder.assign(input);
            BOOST_CHECK(!builder.is_satisfied(invalid, {.thread_pool_size = 2}));
        }
    }

    nested_call_loader nested({{{0x60, 0x01, 0x60, 0x01, 0x0a}, 6}});
    zkevm_basic_input_generator trace(&nested);
    BOOST_REQUIRE(trace.get_execution_status());
    const auto input = circuit_input(trace);
    using limits = zkevm_small_field::call_frame_limits;
    circuit_builder<field_type, zkevm_small_field::zkevm, size, size, size, size, size, size, size, size, size, limits>
        children(96, 16, 3, 2, 1, 80, 64, 1, 128, {.frames = 1});
    const auto [assignment, component, description] = children.assign(input);
    BOOST_REQUIRE(children.is_satisfied(assignment, {.thread_pool_size = 2}));
}

namespace {
    struct memory_access {
        zkevm_opcode opcode;
        zkevm_opcode fault;
        std::size_t stack_reads;
    };

    const std::array<memory_access, 3> memory_accesses {{
        {zkevm_opcode::MLOAD, zkevm_opcode::error_mload, 1},
        {zkevm_opcode::MSTORE, zkevm_opcode::error_mstore, 2},
        {zkevm_opcode::MSTORE8, zkevm_opcode::error_mstore8, 2},
    }};

    std::vector<std::uint8_t> memory_program(const memory_access &access, zkevm_word_type offset,
                                             bool preallocate_word = false) {
        zkevm_opcode_tester code;
        if (preallocate_word) {
            code.push_opcode(zkevm_opcode::PUSH0);
            code.push_opcode(zkevm_opcode::PUSH0);
            code.push_opcode(zkevm_opcode::MSTORE8);
        }
        if (access.stack_reads == 2) {
            code.push_opcode(zkevm_opcode::PUSH1, 0x42u);
        }
        code.push_opcode(zkevm_opcode::PUSH32, offset);
        code.push_opcode(access.opcode);
        code.push_opcode(zkevm_opcode::STOP);
        return code.get_bytecode();
    }
}    // namespace

BOOST_AUTO_TEST_CASE(memory_access_gas_boundaries) {
    using size = std::size_t;
    using limits = zkevm_small_field::call_frame_limits;
    circuit_builder<field_type, zkevm_small_field::zkevm, size, size, size, size, size, size, size, size, size, limits>
        builder(96, 16, 3, 2, 0, 64, 64, 0, 192, {.prove_memory_oog = true});

    for (const auto &access : memory_accesses) {
        // At byte 31 only MSTORE8 fits in one word. At byte 704 all three
        // accesses expand to 23 words, the first nonzero quadratic gas charge.
        const size width_cost = access.opcode == zkevm_opcode::MSTORE8 ? 6 : 9;
        const std::array<std::tuple<size, size, bool>, 3> scenarios {
            {{31, width_cost, false}, {704, 73, false}, {704, 70, true}}};
        for (const auto &[offset, cost, preallocate_word] : scenarios) {
            for (const size gas : {cost - 1, cost}) {
                BOOST_TEST_CONTEXT(opcode_to_string(access.opcode) << " offset " << offset << " gas " << gas) {
                    const bool out_of_gas = gas < cost;
                    const auto program = memory_program(access, offset, preallocate_word);
                    // The prefix uses two PUSH0s and expands an empty memory by one word.
                    const size prefix_gas = preallocate_word ? 10 : 0;
                    nested_call_loader loader(program, 21000 + prefix_gas + 3 * access.stack_reads + gas);
                    zkevm_basic_input_generator trace(&loader);
                    BOOST_REQUIRE(trace.get_execution_status());
                    auto input = circuit_input(trace);
                    const auto expected = opcode_to_number(out_of_gas ? access.fault : access.opcode);
                    const auto step =
                        std::find_if(input.zkevm_states.begin(), input.zkevm_states.end(), [&](const auto &state) {
                            return state.opcode() == expected && state.pc() == program.size() - 2;
                        });
                    BOOST_REQUIRE(step != input.zkevm_states.end());
                    const auto next = std::next(step);
                    BOOST_REQUIRE(next != input.zkevm_states.end());
                    BOOST_CHECK_EQUAL(step->gas(), gas);
                    BOOST_CHECK_EQUAL(next->gas(), 0u);
                    BOOST_CHECK_EQUAL(next->opcode(), opcode_to_number(out_of_gas ? zkevm_opcode::end_transaction :
                                                                                    zkevm_opcode::STOP));
                    if (out_of_gas) {
                        BOOST_CHECK_EQUAL(next->rw_counter() - step->rw_counter(), access.stack_reads);
                        BOOST_CHECK_EQUAL(step->stack_size(), access.stack_reads);
                        BOOST_CHECK_EQUAL(next->memory_size(), 0u);
                        BOOST_CHECK_EQUAL(next->stack_size(), 0u);
                    }
                    auto [assignment, component, desc] = builder.assign(input);
                    BOOST_REQUIRE(builder.is_satisfied(assignment, {.thread_pool_size = 2}));

                    if (out_of_gas && offset == 704 && !preallocate_word) {
                        const auto address_read =
                            std::find_if(input.rw_operations.begin(), input.rw_operations.end(), [&](const auto &rw) {
                                return rw.op == rw_operation_type::stack && !rw.is_write && rw.id == step->call_id() &&
                                       rw.rw_counter == step->rw_counter();
                            });
                        BOOST_REQUIRE(address_read != input.rw_operations.end());
                        BOOST_REQUIRE_EQUAL(address_read->value, zkevm_word_type(offset));
                        // With this address the remaining gas pays for the access.
                        address_read->value = 0;
                        auto [changed, bad_component, bad_desc] = builder.assign(input);
                        BOOST_CHECK(!builder.is_satisfied(changed, {.thread_pool_size = 2}));
                    }
                }
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(affordable_access_beyond_the_prover_memory_bound) {
    // At 4 MiB the expansion costs less than 50 million gas, even for a word store.
    for (const auto &access : memory_accesses) {
        BOOST_TEST_CONTEXT(opcode_to_string(access.opcode)) {
            nested_call_loader loader(memory_program(access, MAX_ZKEVM_MEMORY_SIZE), 50000000);
            zkevm_basic_input_generator trace(&loader);
            BOOST_CHECK(!trace.get_execution_status());
            const auto states = trace.zkevm_states();
            BOOST_REQUIRE(std::any_of(states.begin(), states.end(), [](const auto &step) {
                return step.opcode() == opcode_to_number(zkevm_opcode::PUSH32);
            }));
            BOOST_CHECK(std::none_of(states.begin(), states.end(), [&](const auto &step) {
                return step.opcode() == opcode_to_number(access.fault);
            }));
        }
    }
}

BOOST_FIXTURE_TEST_CASE(nested_memory_access_halts, CircuitTestFixture) {
    using size = std::size_t;
    using limits = zkevm_small_field::call_frame_limits;
    const auto offset = zkevm_word_type(1) << 255;
    std::vector<child_program> children;
    for (const auto &access : memory_accesses) {
        children.push_back({memory_program(access, offset), 100});
    }
    nested_call_loader loader(children);
    zkevm_basic_input_generator trace(&loader);
    BOOST_REQUIRE(trace.get_execution_status());
    const auto input = circuit_input(trace);
    for (const auto &access : memory_accesses) {
        BOOST_TEST_CONTEXT(opcode_to_string(access.opcode)) {
            const auto step = std::find_if(input.zkevm_states.begin(), input.zkevm_states.end(),
                                           [&](const auto &s) { return s.opcode() == opcode_to_number(access.fault); });
            BOOST_REQUIRE(step != input.zkevm_states.end());
            const auto next = std::next(step);
            BOOST_REQUIRE(next != input.zkevm_states.end());
            BOOST_CHECK_EQUAL(next->opcode(), opcode_to_number(zkevm_opcode::end_call));
            BOOST_CHECK_EQUAL(next->call_id(), step->call_id());
            BOOST_CHECK_EQUAL(next->rw_counter() - step->rw_counter(), access.stack_reads);
            BOOST_CHECK_EQUAL(next->stack_size(), step->stack_size());
            BOOST_CHECK_EQUAL(next->memory_size(), step->memory_size());
            BOOST_CHECK_EQUAL(next->gas(), 0u);
            const auto result =
                std::find_if(input.rw_operations.begin(), input.rw_operations.end(), [&](const auto &rw) {
                    return rw.op == rw_operation_type::call_context && rw.id == step->call_id() && !rw.is_write &&
                           rw.address == size(call_context_field::call_status);
                });
            BOOST_REQUIRE(result != input.rw_operations.end());
            BOOST_CHECK_EQUAL(result->value, zkevm_word_type(0));
        }
    }
    circuit_builder<field_type, zkevm_small_field::zkevm, size, size, size, size, size, size, size, size, size, limits>
        builder(256, 32, 3, 2, 0, 256, 96, 0, 512, {.frames = 3, .prove_memory_oog = true});
    auto [assignment, component, description] = builder.assign(input);
    BOOST_REQUIRE(builder.is_satisfied(assignment, {.thread_pool_size = 2}));
    if (generate_proof) {
        using proof_field = nil::crypto3::algebra::fields::babybear_fp4;
        const proof_public_input<proof_field> challenge {{7}};
        const proof_public_input<proof_field> changed_challenge {{8}};
        BOOST_REQUIRE(check_proof<proof_field>(builder.get_circuit(), assignment, description,
                                               {{challenge, true}, {changed_challenge, false}}));
    }
}

BOOST_FIXTURE_TEST_CASE(sstore_halt_gas_boundaries, CircuitTestFixture) {
    using size = std::size_t;
    using limits = zkevm_small_field::call_frame_limits;
    // Each child pushes its value and key (5 gas), then executes its only SSTORE.
    const std::vector<std::uint8_t> set_one {0x60, 1, 0x5f, 0x55, 0x00};
    nested_call_loader loader({
        {set_one, 5 + 22099},    // Cold zero-to-nonzero write costs 22100.
        {set_one, 5 + 22100},
        {set_one, 5 + 2300, 1},    // A cold no-op costs 2200 but must pass the stipend guard.
        {set_one, 5 + 2301, 1},
    });
    zkevm_basic_input_generator trace(&loader, calldata_copy_offsets::native, exceptional_rollback::modified_state);
    BOOST_REQUIRE(trace.get_execution_status());
    auto input = circuit_input(trace);
    const std::array<size, 4> expected_gas {22099, 22100, 2300, 2301};
    const std::array<bool, 4> expected_success {false, true, false, true};
    size child = 0;
    size stipend_call = 0;
    for (auto it = input.zkevm_states.begin(); it != input.zkevm_states.end(); ++it) {
        const auto opcode = opcode_from_number(it->opcode());
        if (opcode != zkevm_opcode::SSTORE && opcode != zkevm_opcode::error_sstore)
            continue;
        BOOST_REQUIRE_LT(child, expected_gas.size());
        BOOST_CHECK_EQUAL(it->gas(), expected_gas[child]);
        if (child == 2)
            stipend_call = it->call_id();
        BOOST_CHECK_EQUAL(opcode == zkevm_opcode::SSTORE, expected_success[child]);
        const auto successor = std::next(it);
        BOOST_REQUIRE(successor != input.zkevm_states.end());
        if (!expected_success[child]) {
            BOOST_CHECK_EQUAL(successor->opcode(), opcode_to_number(zkevm_opcode::end_call));
            BOOST_CHECK_EQUAL(successor->call_id(), it->call_id());
            BOOST_CHECK_EQUAL(successor->gas(), 0u);
            // Four fault observations followed by restoration of the two observed state items.
            BOOST_CHECK_EQUAL(successor->rw_counter() - it->rw_counter(), 6u);
            BOOST_CHECK_EQUAL(it->modified_items_amount(), 2u);
            const auto storage_read =
                std::find_if(input.state_operations.begin(), input.state_operations.end(), [&](const auto &row) {
                    return row.op == rw_operation_type::state && row.id == it->call_id() &&
                           row.rw_counter == it->rw_counter() + 3 && !row.is_write;
                });
            BOOST_REQUIRE(storage_read != input.state_operations.end());
            BOOST_CHECK_EQUAL(storage_read->value, storage_read->previous_value);
        } else {
            BOOST_CHECK_EQUAL(successor->opcode(), opcode_to_number(zkevm_opcode::STOP));
            BOOST_CHECK_EQUAL(successor->gas(), child == 1 ? 0u : 101u);
        }
        const auto status = std::find_if(input.rw_operations.begin(), input.rw_operations.end(), [&](const auto &rw) {
            return rw.op == rw_operation_type::call_context && rw.id == it->call_id() && !rw.is_write &&
                   rw.address == size(call_context_field::call_status);
        });
        BOOST_REQUIRE(status != input.rw_operations.end());
        BOOST_CHECK_EQUAL(status->value, zkevm_word_type(expected_success[child]));
        ++child;
    }
    BOOST_REQUIRE_EQUAL(child, expected_gas.size());
    circuit_builder<field_type, zkevm_small_field::zkevm, size, size, size, size, size, size, size, size, size, limits>
        builder(320, 32, 3, 2, 0, 128, 160, 0, 512, {.frames = 4, .prove_state_rollback = true});
    auto [assignment, component, description] = builder.assign(input);
    BOOST_REQUIRE(builder.is_satisfied(assignment, {.thread_pool_size = 2}));
    change_frame_slot_original(input, stipend_call, 9);
    auto [changed, bad_component, bad_description] = builder.assign(input);
    BOOST_CHECK(!builder.is_satisfied(changed, {.thread_pool_size = 2}));
}

BOOST_AUTO_TEST_CASE(sstore_classification_rejects_the_wrong_side_of_a_gas_boundary) {
    using size = std::size_t;
    using limits = zkevm_small_field::call_frame_limits;
    circuit_builder<field_type, zkevm_small_field::zkevm, size, size, size, size, size, size, size, size, size, limits>
        builder(48, 4, 3, 2, 0, 16, 48, 0, 80, {.prove_state_rollback = true});

    // Keep every gas transition in the root program consistent. Only the decision to halt
    // or to complete the SSTORE changes at the boundary.
    for (bool halt : {true, false}) {
        const std::uint8_t replacement = halt ? 1 : 0;
        const size gas_at_store = halt ? 22099 : 2301;
        nested_call_loader loader({0x60, replacement, 0x5f, 0x55, 0x00}, 21000 + 5 + gas_at_store);
        zkevm_basic_input_generator trace(&loader, calldata_copy_offsets::native, exceptional_rollback::modified_state);
        BOOST_REQUIRE(trace.get_execution_status());
        auto input = circuit_input(trace);
        const auto expected = halt ? zkevm_opcode::error_sstore : zkevm_opcode::SSTORE;
        BOOST_REQUIRE(std::any_of(input.zkevm_states.begin(), input.zkevm_states.end(),
                                  [&](const auto &step) { return step.opcode() == opcode_to_number(expected); }));
        auto [honest, component, description] = builder.assign(input);
        BOOST_REQUIRE(builder.is_satisfied(honest, {.thread_pool_size = 2}));
        constexpr size opcode_column = 3, gas_column = 4;
        const size low_gas_column = zkevm_circuit::state::get_items_amount() + 1;
        size changed_rows = 0;
        for (size row = 0; row < 48; ++row) {
            const auto op = opcode_from_number(static_cast<size>(honest.witness(opcode_column, row).to_integral()));
            if (op == zkevm_opcode::PUSH1 || op == zkevm_opcode::PUSH0 || op == expected ||
                (!halt && (op == zkevm_opcode::STOP || op == zkevm_opcode::end_transaction))) {
                const auto gas = static_cast<size>(honest.witness(gas_column, row).to_integral());
                if (gas == 0)
                    continue;
                const auto changed = halt ? gas + 1 : gas - 1;
                honest.witness(gas_column, row) = changed;
                honest.witness(low_gas_column, row) = changed;
                ++changed_rows;
            }
        }
        BOOST_REQUIRE_GE(changed_rows, 3u);
        BOOST_CHECK(!builder.is_satisfied(honest, {.thread_pool_size = 2}));
        if (!halt) {
            const auto root = std::find_if(input.zkevm_states.begin(), input.zkevm_states.end(), [&](const auto &step) {
                return step.opcode() == opcode_to_number(expected);
            });
            change_frame_slot_original(input, root->call_id(), 9);
            auto [changed_root, bad_component, bad_description] = builder.assign(input);
            BOOST_CHECK(!builder.is_satisfied(changed_root, {.thread_pool_size = 2}));
        }
    }
}

BOOST_AUTO_TEST_CASE(default_exceptional_halts_reject_modified_state) {
    nested_call_loader loader({{{0x5f, 0x54, 0xfe}, 3000}});
    zkevm_basic_input_generator trace(&loader);
    BOOST_CHECK(!trace.get_execution_status());
}

BOOST_FIXTURE_TEST_CASE(modified_state_rolls_back_for_root_and_child_faults, CircuitTestFixture) {
    using size = std::size_t;
    using limits = zkevm_small_field::call_frame_limits;
    const auto byte = [](zkevm_opcode opcode) { return static_cast<std::uint8_t>(opcode_to_number(opcode)); };
    circuit_builder<field_type, zkevm_small_field::zkevm, size, size, size, size, size, size, size, size, size, limits>
        builder(96, 16, 3, 2, 1, 96, 80, 1, 160, {.frames = 1, .prove_state_rollback = true});

    auto check_unwind = [&](nested_call_loader &loader, zkevm_opcode reason, size reads, bool nested) {
        zkevm_basic_input_generator trace(&loader, calldata_copy_offsets::native, exceptional_rollback::modified_state);
        BOOST_REQUIRE(trace.get_execution_status());
        auto input = circuit_input(trace);
        const auto fault = std::find_if(input.zkevm_states.begin(), input.zkevm_states.end(),
                                        [&](const auto &step) { return step.opcode() == opcode_to_number(reason); });
        BOOST_REQUIRE(fault != input.zkevm_states.end());
        const auto &end = *std::next(fault);
        BOOST_CHECK_EQUAL(end.opcode(),
                          opcode_to_number(nested ? zkevm_opcode::end_call : zkevm_opcode::end_transaction));
        BOOST_CHECK_EQUAL(end.gas(), 0u);
        // Each touched slot has one storage item and one access-list item to restore.
        const size restored = reason == zkevm_opcode::error_sstore ? 4 : 2;
        BOOST_CHECK_EQUAL(fault->modified_items_amount(), restored);
        BOOST_CHECK_EQUAL(end.rw_counter(), fault->rw_counter() + reads + restored);
        auto undo = std::find_if(input.state_operations.begin(), input.state_operations.end(), [&](const auto &row) {
            return row.op == rw_operation_type::state && row.id == fault->call_id() && row.storage_key == 0 &&
                   row.is_original && row.is_write && row.rw_counter >= fault->rw_counter() + reads;
        });
        BOOST_REQUIRE(undo != input.state_operations.end());
        BOOST_CHECK_EQUAL(undo->previous_value, 1u);
        BOOST_CHECK_EQUAL(undo->value, nested ? 9u : 0u);
        auto [honest, component, description] = builder.assign(input);
        BOOST_REQUIRE(builder.is_satisfied(honest, {.thread_pool_size = 2}));
        if (nested && generate_proof) {
            using proof_field = nil::crypto3::algebra::fields::babybear_fp4;
            const proof_public_input<proof_field> challenge {{7}};
            BOOST_REQUIRE(check_proof<proof_field>(builder.get_circuit(), honest, description, {{challenge, true}}));
        }

        if (reason == zkevm_opcode::INVALID) {
            undo->value = 1;
            auto [invalid, forged, invalid_description] = builder.assign(input);
            BOOST_CHECK(!builder.is_satisfied(invalid, {.thread_pool_size = 2}));
            undo->value = undo->call_initial_value;

            zkevm_state short_fault(fault->call_id(), fault->bytecode_hash(), fault->pc(), fault->opcode(),
                                    fault->stack_size(), fault->memory_size(), fault->gas(), fault->rw_counter());
            short_fault.load_size_t_field(zkevm_state_size_t_field::depth, fault->depth());
            short_fault.load_size_t_field(zkevm_state_size_t_field::modified_items_amount,
                                          fault->modified_items_amount() - 1);
            *fault = std::move(short_fault);
            auto [shortened, wrong_count, short_description] = builder.assign(input);
            BOOST_CHECK(!builder.is_satisfied(shortened, {.thread_pool_size = 2}));
        }
    };
    const std::vector<std::uint8_t> store {0x60, 1, 0x5f, 0x55};
    const size after_store = 21000 + 5 + 22100;
    for (const auto &[suffix, remaining, reason, reads] :
         std::vector<std::tuple<std::vector<std::uint8_t>, size, zkevm_opcode, size>> {
             {{0xfe}, 20, zkevm_opcode::INVALID, 0},
             {{0x60, 0x42}, 2, zkevm_opcode::error_gas, 0},
             {{0x01}, 20, zkevm_opcode::error_stack, 0},
             {{0x5f, 0x5f, 0x0a}, 13, zkevm_opcode::error_exp, 2},
             {{0x60, 1, 0x60, 1, 0x55}, 6 + 22099, zkevm_opcode::error_sstore, 4},
             {{0x60, 1, 0x5f, 0x5f, 0x39}, 15, zkevm_opcode::error_codecopy, 3},
             {{0x60, 1, 0x5f, 0x5f, 0x37}, 15, zkevm_opcode::error_calldatacopy, 3}}) {
        auto code = store;
        code.insert(code.end(), suffix.begin(), suffix.end());
        nested_call_loader loader(code, after_store + remaining);
        check_unwind(loader, reason, reads, false);
    }
    auto child_code = store;
    child_code.push_back(byte(zkevm_opcode::INVALID));
    nested_call_loader child({{child_code, 10000, 9}});
    check_unwind(child, zkevm_opcode::INVALID, 0, true);
}

BOOST_AUTO_TEST_CASE(state_transition_accepts_empty_and_nonempty_rollback) {
    nested_call_loader loader({
        {{0xfe}, 20},
        {{0x60, 0x01, 0x5f, 0x55, 0x5f, 0x5f, 0xfd}, 50000, 9},
    });
    zkevm_basic_input_generator trace(&loader);
    BOOST_REQUIRE(trace.get_execution_status());

    using state_circuit = zkevm_small_field::state_transition<field_type, GenerationStage::assignment>;
    const state_circuit::input_type input {trace.state_operations(), trace.call_state_data()};
    BOOST_CHECK(std::any_of(input.state_trace.begin(), input.state_trace.end(), [](const auto &row) {
        return row.op == rw_operation_type::state && row.address == 0x201 && row.storage_key == 0 && row.is_original &&
               row.is_write && row.previous_value == 1 && row.value == 9;
    }));

    circuit_builder<field_type, zkevm_small_field::state_transition, std::size_t> builder(input.state_trace.size());
    const auto [assignment, component, description] = builder.assign(input);
    BOOST_CHECK(builder.is_satisfied(assignment));
}

BOOST_FIXTURE_TEST_CASE(sstore_clean_reset_and_warm_dirty_boundaries, CircuitTestFixture) {
    using size = std::size_t;
    using limits = zkevm_small_field::call_frame_limits;
    // Each child starts with slot zero equal to 9. The final SSTORE replaces it with 2.
    const std::vector<std::uint8_t> cold {0x60, 2, 0x5f, 0x55, 0x00};
    const std::vector<std::uint8_t> warm {0x5f, 0x54, 0x50, 0x60, 2, 0x5f, 0x55, 0x00};
    const std::vector<std::uint8_t> dirty {0x60, 1, 0x5f, 0x55, 0x60, 2, 0x5f, 0x55, 0x00};
    nested_call_loader loader({
        {cold, 5 + 4999, 9},
        {cold, 5 + 5000, 9},
        {warm, 2109 + 2899, 9},
        {warm, 2109 + 2900, 9},
        {dirty, 5010 + 2300, 9},
        {dirty, 5010 + 2301, 9},
    });
    zkevm_basic_input_generator trace(&loader, calldata_copy_offsets::native, exceptional_rollback::modified_state);
    BOOST_REQUIRE(trace.get_execution_status());
    const auto input = circuit_input(trace);
    const std::array<size, 6> available {4999, 5000, 2899, 2900, 2300, 2301};
    size child = 0;
    for (auto it = input.zkevm_states.begin(); it != input.zkevm_states.end(); ++it) {
        const auto opcode = opcode_from_number(it->opcode());
        if (opcode != zkevm_opcode::SSTORE && opcode != zkevm_opcode::error_sstore)
            continue;
        if (it->stack_top(1) != 2)
            continue;
        BOOST_REQUIRE_LT(child, available.size());
        const zkevm_word_type account = 0x200 + child;
        const bool succeeds = child % 2 == 1;
        BOOST_CHECK_EQUAL(it->call_context_address(), account);
        BOOST_CHECK_EQUAL(it->was_accessed(account, 0, 0), child >= 2);
        BOOST_CHECK_EQUAL(it->initial_storage(0), 9u);
        BOOST_CHECK_EQUAL(it->storage(0), child >= 4 ? 1u : 9u);
        BOOST_CHECK_EQUAL(it->gas(), available[child]);
        BOOST_CHECK_EQUAL(opcode == zkevm_opcode::SSTORE, succeeds);
        const auto next = std::next(it);
        BOOST_REQUIRE(next != input.zkevm_states.end());
        BOOST_CHECK_EQUAL(next->opcode(), opcode_to_number(succeeds ? zkevm_opcode::STOP : zkevm_opcode::end_call));
        // A dirty write at the first stipend-permitted gas level consumes exactly 100.
        BOOST_CHECK_EQUAL(next->gas(), child == 5 ? 2201u : 0u);
        ++child;
    }
    BOOST_REQUIRE_EQUAL(child, available.size());
    circuit_builder<field_type, zkevm_small_field::zkevm, size, size, size, size, size, size, size, size, size, limits>
        builder(384, 32, 3, 2, 0, 160, 192, 0, 640, {.frames = 6, .prove_state_rollback = true});
    auto [assignment, component, description] = builder.assign(input);
    BOOST_CHECK(builder.is_satisfied(assignment, {.thread_pool_size = 2}));
}
