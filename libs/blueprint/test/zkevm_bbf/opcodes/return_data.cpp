#define BOOST_TEST_MODULE blueprint_plonk_opcodes_test_return_data

#include <algorithm>
#include <iterator>
#include <limits>
#include <numeric>
#include <stdexcept>

#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/fields/arithmetic_params/babybear.hpp>
#include <nil/crypto3/algebra/fields/babybear/base_field.hpp>
#include <nil/blueprint/bbf/circuit_builder.hpp>
#include <nil/blueprint/zkevm_bbf/input_generators/basic_input_generator.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/opcode_tester.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/circuits/zkevm.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/opcodes/return.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/return_data.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/call_copy.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/rw_8.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/state.hpp>

namespace {
    using nil::blueprint::w_to_16;
    using nil::blueprint::zkevm_word_type;
    using namespace nil::blueprint::bbf;
    namespace small = zkevm_small_field;
    using field_type = nil::crypto3::algebra::fields::babybear;

    constexpr std::size_t call_id = 4;
    constexpr std::size_t first_memory_read = 17;

    struct return_input {
        zkevm_word_type offset;
        zkevm_word_type length;
        std::vector<copy_event> copy_events;
    };

    template<typename FieldType, GenerationStage stage>
    class return_data_test_component {
        using base = generic_component<FieldType, stage>;
        using context_type = typename base::context_type;
        using return_data = small::return_data<FieldType, stage, MAX_ZKEVM_MEMORY_SIZE>;
        using copy_table = small::copy_table<FieldType, stage>;

        static constexpr std::size_t stack_columns = 32;
        static constexpr std::size_t copy_rows = 2;

    public:
        using table_params = typename base::table_params;
        using TYPE = typename base::TYPE;
        using input_type = std::conditional_t<stage == GenerationStage::assignment, return_input, std::monostate>;

        static table_params get_minimal_requirements() {
            return {stack_columns + return_data::witness_columns + copy_table::get_witness_amount(), 0, 0, 4};
        }

        static void allocate_public_inputs(context_type &, input_type &) {
        }

        return_data_test_component(context_type &context, const input_type &input) {
            typename return_data::input_type data_input {};
            typename copy_table::input_type copy_input {};
            if constexpr (stage == GenerationStage::assignment) {
                const auto offset_limbs = w_to_16(input.offset);
                const auto length_limbs = w_to_16(input.length);
                for (std::size_t i = 0; i < offset_limbs.size(); ++i) {
                    data_input.stack_offset[i] = offset_limbs[i];
                    data_input.stack_length[i] = length_limbs[i];
                }
                copy_input.copy_events = input.copy_events;
            }
            data_input.call_id = call_id;
            data_input.memory_rw_counter = first_memory_read;
            for (std::size_t i = 0; i < data_input.stack_offset.size(); ++i) {
                context.allocate(data_input.stack_offset[i], i, 0, column_type::witness);
                context.allocate(data_input.stack_length[i], i + stack_columns / 2, 0, column_type::witness);
            }

            std::vector<std::size_t> helper_area(return_data::witness_columns);
            std::iota(helper_area.begin(), helper_area.end(), stack_columns);
            auto helper_context = context.subcontext(helper_area, 0, 1);
            return_data helper(helper_context, data_input);

            std::vector<std::size_t> copy_area(copy_table::get_witness_amount());
            std::iota(copy_area.begin(), copy_area.end(), stack_columns + helper_area.size());
            auto copy_context = context.subcontext(copy_area, 0, copy_rows);
            copy_table copy(copy_context, copy_input, copy_rows);
        }
    };

    copy_event copy(std::size_t offset, std::size_t length) {
        return return_copy_event(call_id, offset, first_memory_read, length);
    }

    using builder_type = circuit_builder<field_type, return_data_test_component>;
}    // namespace

BOOST_AUTO_TEST_CASE(return_data_checks_the_full_stack_words_and_the_memory_bound) {
    builder_type builder;
    const auto accepts = [&](const return_input &input) {
        auto [assignment, component, description] = builder.assign(input);
        return builder.is_satisfied(assignment, {.thread_pool_size = 1});
    };

    const zkevm_word_type large_word = (zkevm_word_type(1) << 255) + 1;
    constexpr auto limit = MAX_ZKEVM_MEMORY_SIZE;
    BOOST_CHECK(accepts({large_word, 0, {}}));
    BOOST_CHECK(accepts({0x10005, 3, {copy(0x10005, 3)}}));
    BOOST_CHECK(accepts({limit - 1, 1, {copy(limit - 1, 1)}}));
    BOOST_CHECK(accepts({0, limit, {copy(0, limit)}}));

    BOOST_CHECK(!accepts({large_word, 1, {copy(1, 1)}}));
    BOOST_CHECK(!accepts({0, large_word, {copy(0, 1)}}));
    BOOST_CHECK(!accepts({limit - 1, 2, {copy(limit - 1, 2)}}));
    BOOST_CHECK(!accepts({limit + 1, 1, {copy(limit + 1, 1)}}));
    BOOST_CHECK(!accepts({0, limit + 1, {copy(0, limit + 1)}}));

    auto [assignment, component, description] = builder.assign({0x10005, 3, {copy(0x10005, 3)}});
    // Preserve the decoded offset while moving a carry between limbs.
    assignment.witness(14, 0) += 1;
    assignment.witness(15, 0) -= 0x10000;
    assignment.witness(36, 0) += 1;
    BOOST_CHECK(!builder.is_satisfied(assignment, {.thread_pool_size = 1}));
}

BOOST_AUTO_TEST_CASE(return_data_checks_the_copy_event) {
    builder_type builder;
    constexpr std::size_t offset = 19;
    constexpr std::size_t length = 3;
    const auto accepts = [&](const std::vector<copy_event> &events) {
        auto [assignment, component, description] = builder.assign({offset, length, events});
        return builder.is_satisfied(assignment, {.thread_pool_size = 1});
    };

    const auto expected = copy(offset, length);
    BOOST_REQUIRE(accepts({expected}));
    BOOST_CHECK(!accepts({}));
    const std::array members {&copy_event::src_counter_1, &copy_event::src_counter_2, &copy_event::dst_counter_1,
                              &copy_event::dst_counter_2, &copy_event::length};
    for (auto member : members) {
        auto forged = expected;
        ++(forged.*member);
        BOOST_CHECK(!accepts({forged}));
    }
    auto forged = expected;
    ++forged.source_id;
    BOOST_CHECK(!accepts({forged}));
    forged = expected;
    ++forged.destination_id;
    BOOST_CHECK(!accepts({forged}));
    forged = expected;
    forged.destination_type = copy_operand_type::calldata;
    BOOST_CHECK(!accepts({forged}));
}

BOOST_AUTO_TEST_CASE(empty_return_does_not_expand_memory_in_the_trace) {
    const zkevm_word_type large_offset = (zkevm_word_type(1) << 255) + 0x10000u;
    zkevm_opcode_tester program;
    program.push_opcode(zkevm_opcode::PUSH0);
    program.push_opcode(zkevm_opcode::PUSH32, large_offset);
    program.push_opcode(zkevm_opcode::RETURN);
    opcode_tester_block_loader loader(program);
    zkevm_basic_input_generator trace((abstract_block_loader *)&loader);
    BOOST_REQUIRE(trace.get_execution_status());

    const auto states = trace.zkevm_states();
    const auto returned = std::find_if(states.begin(), states.end(), [](const auto &state) {
        return state.opcode() == opcode_to_number(zkevm_opcode::RETURN);
    });
    BOOST_REQUIRE(returned != states.end());
    const auto end = std::next(returned);
    BOOST_REQUIRE(end != states.end());
    BOOST_CHECK_EQUAL(end->opcode(), opcode_to_number(zkevm_opcode::end_transaction));
    BOOST_CHECK_EQUAL(end->gas(), returned->gas());
    BOOST_CHECK(trace.copy_events().empty());
}

namespace {
    struct halt_trace {
        zkevm_state before;
        zkevm_state after;
        short_rw_operations_vector rw;
        state_operations_vector state;
        std::vector<copy_event> copy;
    };

    constexpr std::size_t halt_witness_columns = 64;

    template<typename FieldType, GenerationStage stage>
    class halt_test_component {
        using base = generic_component<FieldType, stage>;
        using context_type = typename base::context_type;
        using state = small::state_vars<FieldType, stage>;
        using RW8 = small::rw_8_table<FieldType, stage>;
        using RW256 = small::rw_256_table<FieldType, stage>;
        using StateTable = small::state_table<FieldType, stage>;
        using CallCopy = small::call_copy<FieldType, stage>;
        static constexpr auto opcode_mode = small::state_table_mode::opcode;
        static constexpr std::size_t rows = 128;
        static constexpr std::size_t copy_rows = 16;

    public:
        using table_params = typename base::table_params;
        using TYPE = typename base::TYPE;
        using input_type = std::conditional_t<stage == GenerationStage::assignment, halt_trace, std::monostate>;

        static table_params get_minimal_requirements(bool) {
            return {halt_witness_columns + 8 + RW8::get_witness_amount(1) + RW256::get_witness_amount(1) +
                        StateTable::get_witness_amount(opcode_mode) +
                        CallCopy::get_minimal_requirements(copy_rows).witnesses,
                    0, 0, rows};
        }

        static void allocate_public_inputs(context_type &, input_type &, bool) {
        }

        halt_test_component(context_type &context, const input_type &input, bool revert) {
            const auto columns = [](std::size_t start, std::size_t count) {
                std::vector<std::size_t> result(count);
                std::iota(result.begin(), result.end(), start);
                return result;
            };
            auto op_context = context.subcontext(columns(0, halt_witness_columns), 1, 2);
            std::size_t next_col = halt_witness_columns + 8;
            auto rw8_context = context.subcontext(columns(next_col, RW8::get_witness_amount(1)), 0, rows);
            next_col += RW8::get_witness_amount(1);
            auto rw256_context = context.subcontext(columns(next_col, RW256::get_witness_amount(1)), 0, rows);
            next_col += RW256::get_witness_amount(1);
            auto state_context =
                context.subcontext(columns(next_col, StateTable::get_witness_amount(opcode_mode)), 0, rows);
            next_col += StateTable::get_witness_amount(opcode_mode);
            auto copy_context = context.subcontext(
                columns(next_col, CallCopy::get_minimal_requirements(copy_rows).witnesses), 0, copy_rows);

            std::vector<state> snapshots(4);
            typename RW8::input_type rw_input {};
            typename StateTable::input_type state_input {};
            typename CallCopy::input_type copy_input {};
            if constexpr (stage == GenerationStage::assignment) {
                rw_input = input.rw;
                state_input = input.state;
                copy_input = input.copy;
                const auto snapshot = [](const zkevm_state &trace) -> state {
                    return {trace.call_id(),
                            1,
                            trace.pc(),
                            trace.opcode(),
                            trace.gas(),
                            trace.stack_size(),
                            (trace.memory_size() + 31) / 32,
                            trace.rw_counter()};
                };
                snapshots[1] = snapshots[2] = snapshot(input.before);
                snapshots[3] = snapshot(input.after);
            }
            for (std::size_t row = 1; row < snapshots.size(); ++row) {
                auto &snapshot = snapshots[row];
                const std::array<TYPE *, 8> values = {
                    &snapshot.call_id, &snapshot.bytecode_id, &snapshot.pc,          &snapshot.opcode,
                    &snapshot.gas,     &snapshot.stack_size,  &snapshot.memory_size, &snapshot.rw_counter};
                for (std::size_t i = 0; i < values.size(); ++i) {
                    context.allocate(*values[i], halt_witness_columns + i, row, column_type::witness);
                }
            }

            RW8 rw8(rw8_context, rw_input, rows, 1);
            RW256 rw256(rw256_context, rw_input, rows, 1);
            StateTable state_table(state_context, state_input, rows, opcode_mode);
            CallCopy call_copy(copy_context, copy_input, copy_rows);
            small::zkevm_return_operation<FieldType> return_operation;
            small::zkevm_return_operation<FieldType, true> revert_operation;
            auto &opcode = revert ? static_cast<small::opcode_abstract<FieldType> &>(revert_operation) :
                                    static_cast<small::opcode_abstract<FieldType> &>(return_operation);
            if constexpr (stage == GenerationStage::assignment) {
                opcode.fill_context(op_context, input.before);
            } else {
                opcode.fill_context(op_context, small::zkevm_state_vars<FieldType>(snapshots, 2));
            }
        }
    };

    struct chained_returns { };
    struct return_size_reads {
        bool reverted;
    };
    constexpr std::size_t copy_destination = 64;
    const auto empty_copy_destination = std::numeric_limits<zkevm_word_type>::max();
    struct return_data_copies {
        bool reverted;
        zkevm_word_type length = 2;
        zkevm_word_type source = 1;
        zkevm_word_type destination = copy_destination;
    };

    class halt_block_loader : public abstract_block_loader {
        std::map<zkevm_word_type, zkevm_account> accounts;
        static constexpr std::size_t sender = 0xaa;
        static constexpr std::size_t caller = 0xbb;
        static constexpr std::size_t callee = 0xcc;
        static constexpr std::size_t leaf = 0xdd;
        bool pending = true;

        void load_code(std::size_t address, const std::vector<std::uint8_t> &code) {
            accounts[address].address = address;
            accounts[address].bytecode = code;
            accounts[address].code_hash = zkevm_keccak_hash(code);
        }

        void initialize_sender() {
            accounts[sender].address = sender;
            accounts[sender].balance = 0xffffffffu;
        }

        static void append_call(zkevm_opcode_tester &program, std::size_t target) {
            program.push_opcode(zkevm_opcode::PUSH1, 1u);    // return buffer length
            for (std::size_t i = 0; i < 4; ++i) {
                program.push_opcode(zkevm_opcode::PUSH0);    // return offset, calldata size/offset, value
            }
            program.push_opcode(zkevm_opcode::PUSH1, target);
            program.push_opcode(zkevm_opcode::PUSH3, 200000u);
            program.push_opcode(zkevm_opcode::CALL);
        }

        static zkevm_opcode_tester call_program(std::size_t target) {
            zkevm_opcode_tester program;
            append_call(program, target);
            return program;
        }

    public:
        halt_block_loader(bool reverted, bool nested) {
            initialize_sender();
            zkevm_opcode_tester body;
            if (reverted) {
                body.push_opcode(zkevm_opcode::PUSH1, 1u);
                body.push_opcode(zkevm_opcode::PUSH0);
                body.push_opcode(zkevm_opcode::SSTORE);
            }
            body.push_opcode(zkevm_opcode::PUSH1, 1u);
            body.push_opcode(zkevm_opcode::PUSH2, nested ? 1024u : 32u);
            body.push_opcode(reverted ? zkevm_opcode::REVERT : zkevm_opcode::RETURN);
            load_code(nested ? callee : caller, body.get_bytecode());
            if (nested) {
                auto entry = call_program(callee);
                entry.push_opcode(zkevm_opcode::STOP);
                load_code(caller, entry.get_bytecode());
            }
        }

        explicit halt_block_loader(chained_returns) {
            initialize_sender();
            zkevm_opcode_tester leaf_program;
            leaf_program.push_opcode(zkevm_opcode::PUSH1, 0x42u);
            leaf_program.push_opcode(zkevm_opcode::PUSH0);
            leaf_program.push_opcode(zkevm_opcode::MSTORE8);
            leaf_program.push_opcode(zkevm_opcode::PUSH1, 1u);
            leaf_program.push_opcode(zkevm_opcode::PUSH0);
            leaf_program.push_opcode(zkevm_opcode::RETURN);
            load_code(leaf, leaf_program.get_bytecode());

            auto middle = call_program(leaf);
            middle.push_opcode(zkevm_opcode::PUSH1, 1u);
            middle.push_opcode(zkevm_opcode::PUSH0);
            middle.push_opcode(zkevm_opcode::RETURN);
            load_code(callee, middle.get_bytecode());

            auto entry = call_program(callee);
            entry.push_opcode(zkevm_opcode::STOP);
            load_code(caller, entry.get_bytecode());
        }

        explicit halt_block_loader(return_size_reads test) {
            initialize_sender();
            zkevm_opcode_tester body;
            body.push_opcode(zkevm_opcode::RETURNDATASIZE);
            body.push_opcode(zkevm_opcode::PUSH1, 3u);
            body.push_opcode(zkevm_opcode::PUSH0);
            body.push_opcode(test.reverted ? zkevm_opcode::REVERT : zkevm_opcode::RETURN);
            load_code(callee, body.get_bytecode());

            zkevm_opcode_tester empty;
            empty.push_opcode(zkevm_opcode::STOP);
            load_code(leaf, empty.get_bytecode());

            zkevm_opcode_tester entry;
            entry.push_opcode(zkevm_opcode::RETURNDATASIZE);
            append_call(entry, callee);
            entry.push_opcode(zkevm_opcode::RETURNDATASIZE);
            append_call(entry, leaf);
            entry.push_opcode(zkevm_opcode::RETURNDATASIZE);
            entry.push_opcode(zkevm_opcode::STOP);
            load_code(caller, entry.get_bytecode());
        }

        explicit halt_block_loader(return_data_copies test) {
            initialize_sender();
            zkevm_opcode_tester body;
            body.push_opcode(zkevm_opcode::PUSH3, 0x112233u);
            body.push_opcode(zkevm_opcode::PUSH0);
            body.push_opcode(zkevm_opcode::MSTORE);
            body.push_opcode(zkevm_opcode::PUSH1, 3u);
            body.push_opcode(zkevm_opcode::PUSH1, 29u);
            body.push_opcode(test.reverted ? zkevm_opcode::REVERT : zkevm_opcode::RETURN);
            load_code(callee, body.get_bytecode());

            auto entry = call_program(callee);
            // CALL copies one byte to memory. Fetch the remaining two bytes from the return buffer.
            for (const auto &operand : {test.length, test.source, test.destination}) {
                if (operand == 0) {
                    entry.push_opcode(zkevm_opcode::PUSH0);
                } else {
                    entry.push_opcode(operand <= 0xff ? zkevm_opcode::PUSH1 : zkevm_opcode::PUSH32, operand);
                }
            }
            entry.push_opcode(zkevm_opcode::RETURNDATACOPY);
            entry.push_opcode(zkevm_opcode::PUSH0);
            entry.push_opcode(zkevm_opcode::PUSH1, 3u);
            entry.push_opcode(zkevm_opcode::PUSH32, empty_copy_destination);
            entry.push_opcode(zkevm_opcode::RETURNDATACOPY);
            entry.push_opcode(zkevm_opcode::PUSH1, copy_destination);
            entry.push_opcode(zkevm_opcode::MLOAD);
            entry.push_opcode(zkevm_opcode::STOP);
            load_code(caller, entry.get_bytecode());
        }

        zkevm_block load_block() override {
            pending = false;
            zkevm_block block {};
            block.number = 1;
            block.tx_amount = 1;
            return block;
        }

        bool are_there_more_blocks() override {
            return pending;
        }

        std::tuple<zkevm_transaction, std::map<zkevm_word_type, zkevm_account>, std::set<zkevm_word_type>>
            load_transaction(std::size_t) override {
            zkevm_transaction tx {};
            tx.from = sender;
            tx.to = caller;
            tx.gas = 30000000;
            std::set<zkevm_word_type> existing;
            for (const auto &[address, account] : accounts) {
                existing.insert(address);
            }
            return {tx, accounts, existing};
        }

        std::tuple<zkevm_word_type, std::size_t, std::vector<std::uint8_t>>
            compute_precompile(zkevm_word_type, std::vector<std::uint8_t>) override {
            throw std::logic_error("The halt test calls a regular contract");
        }
    };

    using zk_evm = small::zkevm<field_type, GenerationStage::assignment>;
    using arg = std::size_t;
    using execution_builder = circuit_builder<field_type, small::zkevm, arg, arg, arg, arg, arg, arg, arg, arg, arg,
                                              small::call_frame_limits>;

    zk_evm::input_type execution_input(const zkevm_basic_input_generator &trace) {
        zk_evm::input_type input {};
        input.rlc_challenge = 7;
        input.bytecodes = trace.bytecodes();
        input.rw_operations = trace.short_rw_operations();
        input.state_operations = trace.state_operations();
        input.copy_events = trace.copy_events();
        input.zkevm_states = trace.zkevm_states();
        input.timeline = trace.timeline();
        return input;
    }
}    // namespace

BOOST_AUTO_TEST_CASE(return_and_revert_check_nested_halts_and_expand_memory) {
    for (const bool reverted : {false, true}) {
        circuit_builder<field_type, halt_test_component, bool> builder(reverted);
        for (const bool nested : {false, true}) {
            halt_block_loader loader(reverted, nested);
            zkevm_basic_input_generator trace(&loader);
            BOOST_REQUIRE(trace.get_execution_status());
            const auto states = trace.zkevm_states();
            const auto opcode = opcode_to_number(reverted ? zkevm_opcode::REVERT : zkevm_opcode::RETURN);
            const auto before = std::find_if(states.begin(), states.end(),
                                             [opcode](const auto &state) { return state.opcode() == opcode; });
            BOOST_REQUIRE(before != states.end());
            const auto after = std::next(before);
            BOOST_REQUIRE(after != states.end());
            BOOST_CHECK_EQUAL(after->opcode(),
                              opcode_to_number(nested ? zkevm_opcode::end_call : zkevm_opcode::end_transaction));
            BOOST_CHECK_EQUAL(before->gas() - after->gas(), nested ? 101 : 6);
            const auto count = reverted ? before->modified_items_amount() : 0;
            if (reverted) {
                BOOST_CHECK_GT(count, 0);
            }
            BOOST_CHECK_EQUAL(after->rw_counter() - before->rw_counter(), 4 + count);

            halt_trace input {*before, *after, trace.short_rw_operations(), trace.state_operations(),
                              trace.copy_events()};
            auto [assignment, component, description] = builder.assign(input);
            BOOST_REQUIRE(builder.is_satisfied(assignment, {.thread_pool_size = 1}));

            auto incorrect = assignment;
            incorrect.witness(halt_witness_columns + 4, 3) += 1;
            BOOST_CHECK(!builder.is_satisfied(incorrect, {.thread_pool_size = 1}));
            incorrect = assignment;
            incorrect.witness(halt_witness_columns + 7, 3) += 1;
            BOOST_CHECK(!builder.is_satisfied(incorrect, {.thread_pool_size = 1}));
            incorrect = assignment;
            incorrect.witness(halt_witness_columns + 3, 3) =
                opcode_to_number(nested ? zkevm_opcode::end_transaction : zkevm_opcode::end_call);
            BOOST_CHECK(!builder.is_satisfied(incorrect, {.thread_pool_size = 1}));

            const auto outcome = std::find_if(input.rw.begin(), input.rw.end(), [&](const auto &entry) {
                return entry.id == before->call_id() && entry.op == rw_operation_type::call_context &&
                       entry.address == std::size_t(call_context_field::call_status);
            });
            BOOST_REQUIRE(outcome != input.rw.end());
            outcome->value = reverted ? 1 : 0;
            auto [bad_outcome, bad_outcome_component, bad_outcome_description] = builder.assign(input);
            BOOST_CHECK(!builder.is_satisfied(bad_outcome, {.thread_pool_size = 1}));
            outcome->value = reverted ? 0 : 1;

            if (reverted) {
                const auto rollback = std::find_if(input.state.begin(), input.state.end(), [&](const auto &entry) {
                    return entry.id == before->call_id() && entry.op == rw_operation_type::state_call_context &&
                           entry.address == std::size_t(state_call_context_fields::modified_items);
                });
                BOOST_REQUIRE(rollback != input.state.end());
                ++rollback->value;
                auto [bad_state, bad_component, bad_description] = builder.assign(input);
                BOOST_CHECK(!builder.is_satisfied(bad_state, {.thread_pool_size = 1}));
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(zk_evm_restores_the_parent_after_return_or_revert) {
    execution_builder builder(64, 8, 1, 1, 0, 64, 64, 0, 128, small::call_frame_limits {.frames = 1, .copy_rows = 16});
    const auto opcodes = small::get_opcode_implementations<field_type>(false);

    for (const bool reverted : {false, true}) {
        halt_block_loader loader(reverted, true);
        zkevm_basic_input_generator trace(&loader);
        BOOST_REQUIRE(trace.get_execution_status());
        const auto input = execution_input(trace);
        auto [assignment, component, description] = builder.assign(input);
        BOOST_REQUIRE(builder.is_satisfied(assignment, {.thread_pool_size = 1}));

        if (reverted) {
            const auto &states = input.zkevm_states;
            const auto end_call = std::find_if(states.begin(), states.end(), [](const auto &step) {
                return step.opcode() == opcode_to_number(zkevm_opcode::end_call);
            });
            BOOST_REQUIRE(end_call != states.end());
            const auto resumed = std::next(end_call);
            BOOST_REQUIRE(resumed != states.end());
            BOOST_REQUIRE_EQUAL(resumed->opcode(), opcode_to_number(zkevm_opcode::STOP));
            std::size_t resumed_row = 0;
            for (auto step = states.begin(); step != resumed; ++step) {
                resumed_row += opcodes.at(opcode_from_number(step->opcode()))->rows_amount();
            }
            // STOP does not use this stack value before clearing the transaction frame.
            constexpr std::size_t stack_size_column = 5;
            assignment.witness(stack_size_column, resumed_row) += 1;
            BOOST_CHECK(!builder.is_satisfied(assignment, {.thread_pool_size = 1}));
        }
    }
}

BOOST_AUTO_TEST_CASE(zk_evm_copies_a_returned_byte_across_two_frame_restores) {
    halt_block_loader loader(chained_returns {});
    zkevm_basic_input_generator trace(&loader);
    BOOST_REQUIRE(trace.get_execution_status());
    const auto input = execution_input(trace);
    std::vector<std::size_t> call_ids;
    for (const auto &step : input.zkevm_states) {
        if (step.opcode() == opcode_to_number(zkevm_opcode::start_transaction) ||
            step.opcode() == opcode_to_number(zkevm_opcode::start_call)) {
            call_ids.push_back(step.call_id());
        }
    }
    BOOST_REQUIRE_EQUAL(call_ids.size(), 3);

    std::size_t copies = 0;
    for (const auto &event : input.copy_events) {
        if (event.source_type == copy_operand_type::returndata && event.destination_type == copy_operand_type::memory) {
            BOOST_REQUIRE_LT(copies, 2);
            BOOST_CHECK_EQUAL(event.source_id, call_ids[2 - copies]);
            BOOST_CHECK_EQUAL(event.destination_id, call_ids[1 - copies]);
            BOOST_REQUIRE_EQUAL(event.length, 1);
            BOOST_CHECK_EQUAL(event.get_value(0), 0x42);
            ++copies;
        }
    }
    BOOST_REQUIRE_EQUAL(copies, 2);

    execution_builder builder(80, 8, 1, 1, 0, 64, 64, 0, 128, small::call_frame_limits {.frames = 2, .copy_rows = 16});
    auto [assignment, component, description] = builder.assign(input);
    BOOST_CHECK(builder.is_satisfied(assignment, {.thread_pool_size = 1}));
}

BOOST_AUTO_TEST_CASE(zk_evm_returns_the_size_of_the_current_return_buffer) {
    execution_builder builder(96, 8, 1, 1, 0, 64, 64, 0, 128, small::call_frame_limits {.frames = 2, .copy_rows = 16});
    constexpr std::array<std::size_t, 4> expected_sizes {0, 0, 3, 0};
    for (const bool reverted : {false, true}) {
        halt_block_loader loader(return_size_reads {reverted});
        zkevm_basic_input_generator trace(&loader);
        BOOST_REQUIRE(trace.get_execution_status());
        auto input = execution_input(trace);
        std::size_t index = 0;
        auto nonempty_push = input.rw_operations.end();
        for (auto step = input.zkevm_states.begin(); step != input.zkevm_states.end(); ++step) {
            if (step->opcode() != opcode_to_number(zkevm_opcode::RETURNDATASIZE)) {
                continue;
            }
            BOOST_REQUIRE_LT(index, expected_sizes.size());
            const auto write =
                std::find_if(input.rw_operations.begin(), input.rw_operations.end(), [&](const auto &op) {
                    return op.op == rw_operation_type::stack && op.is_write && op.rw_counter == step->rw_counter() + 1;
                });
            BOOST_REQUIRE(write != input.rw_operations.end());
            BOOST_CHECK_EQUAL(write->id, step->call_id());
            BOOST_CHECK_EQUAL(write->address, step->stack_size());
            BOOST_CHECK_EQUAL(write->value, expected_sizes[index]);
            if (expected_sizes[index] != 0) {
                nonempty_push = write;
            }
            ++index;
        }
        BOOST_REQUIRE_EQUAL(index, expected_sizes.size());
        BOOST_REQUIRE(nonempty_push != input.rw_operations.end());
        auto [assignment, component, description] = builder.assign(input);
        BOOST_REQUIRE(builder.is_satisfied(assignment, {.thread_pool_size = 1}));

        // The child's three return bytes are reported even though CALL copied only one.
        nonempty_push->value = 1;
        auto [incorrect, incorrect_component, incorrect_description] = builder.assign(input);
        BOOST_CHECK(!builder.is_satisfied(incorrect, {.thread_pool_size = 1}));
    }
}

BOOST_AUTO_TEST_CASE(zk_evm_copies_child_return_data_and_ignores_empty_copy_destination) {
    execution_builder builder(96, 8, 1, 1, 0, 96, 64, 0, 128, small::call_frame_limits {.frames = 1, .copy_rows = 16});
    for (const bool reverted : {false, true}) {
        BOOST_TEST_CONTEXT("child reverted = " << reverted) {
            halt_block_loader loader(return_data_copies {reverted});
            zkevm_basic_input_generator trace(&loader);
            BOOST_REQUIRE(trace.get_execution_status());
            const auto input = execution_input(trace);
            const auto &states = input.zkevm_states;
            const auto copy_opcode = opcode_to_number(zkevm_opcode::RETURNDATACOPY);
            const auto is_copy = [copy_opcode](const auto &step) { return step.opcode() == copy_opcode; };
            const auto copy = std::find_if(states.begin(), states.end(), is_copy);
            BOOST_REQUIRE(copy != states.end());
            const auto after_copy = std::next(copy);
            BOOST_REQUIRE(after_copy != states.end());
            const auto empty_copy = std::find_if(after_copy, states.end(), is_copy);
            BOOST_REQUIRE(empty_copy != states.end());
            const auto after_empty_copy = std::next(empty_copy);
            BOOST_REQUIRE(after_empty_copy != states.end());

            const auto child = std::find_if(states.begin(), copy, [reverted](const auto &step) {
                return step.opcode() == opcode_to_number(reverted ? zkevm_opcode::REVERT : zkevm_opcode::RETURN);
            });
            BOOST_REQUIRE(child != copy);
            BOOST_CHECK_NE(copy->call_id(), child->call_id());
            BOOST_CHECK_EQUAL(copy->stack_top(), copy_destination);
            BOOST_CHECK_EQUAL(copy->stack_top(1), 1);
            BOOST_CHECK_EQUAL(copy->stack_top(2), 2);
            BOOST_CHECK_EQUAL(after_copy->stack_size() + 3, copy->stack_size());
            BOOST_CHECK_EQUAL(after_copy->pc(), copy->pc() + 1);
            BOOST_CHECK_EQUAL(after_copy->rw_counter() - copy->rw_counter(), 8);
            BOOST_CHECK_EQUAL((after_copy->memory_size() + 31) / 32, 3);
            BOOST_CHECK_EQUAL(copy->gas() - after_copy->gas(), 12);

            const auto event = std::find_if(input.copy_events.begin(), input.copy_events.end(), [&](const auto &event) {
                return event.source_type == copy_operand_type::returndata &&
                       event.src_counter_2 == copy->rw_counter() + 4;
            });
            BOOST_REQUIRE(event != input.copy_events.end());
            BOOST_CHECK_EQUAL(event->source_id, child->call_id());
            BOOST_CHECK_EQUAL(event->src_counter_1, 1);
            BOOST_CHECK(event->destination_type == copy_operand_type::memory);
            BOOST_CHECK_EQUAL(event->destination_id, copy->call_id());
            BOOST_CHECK_EQUAL(event->dst_counter_1, copy_destination);
            BOOST_CHECK_EQUAL(event->dst_counter_2, event->src_counter_2 + 2);
            BOOST_REQUIRE_EQUAL(event->length, 2);
            BOOST_REQUIRE_EQUAL(event->size(), 2);
            BOOST_CHECK_EQUAL(event->get_value(0), 0x22);
            BOOST_CHECK_EQUAL(event->get_value(1), 0x33);

            BOOST_CHECK_EQUAL(empty_copy->stack_top(), empty_copy_destination);
            BOOST_CHECK_EQUAL(empty_copy->stack_top(1), 3);
            BOOST_CHECK_EQUAL(empty_copy->stack_top(2), 0);
            BOOST_CHECK_EQUAL(after_empty_copy->stack_size() + 3, empty_copy->stack_size());
            BOOST_CHECK_EQUAL(after_empty_copy->pc(), empty_copy->pc() + 1);
            BOOST_CHECK_EQUAL(after_empty_copy->memory_size(), empty_copy->memory_size());
            BOOST_CHECK_EQUAL(after_empty_copy->rw_counter() - empty_copy->rw_counter(), 4);
            BOOST_CHECK_EQUAL(empty_copy->gas() - after_empty_copy->gas(), 3);
            BOOST_CHECK(std::none_of(input.rw_operations.begin(), input.rw_operations.end(), [&](const auto &op) {
                return op.rw_counter >= empty_copy->rw_counter() && op.rw_counter < after_empty_copy->rw_counter() &&
                       (op.op == rw_operation_type::memory || op.op == rw_operation_type::returndata);
            }));

            const auto read = std::find_if(after_empty_copy, states.end(), [](const auto &step) {
                return step.opcode() == opcode_to_number(zkevm_opcode::MLOAD);
            });
            BOOST_REQUIRE(read != states.end());
            const auto stop = std::next(read);
            BOOST_REQUIRE(stop != states.end());
            BOOST_REQUIRE_EQUAL(stop->opcode(), opcode_to_number(zkevm_opcode::STOP));
            const auto loaded =
                std::find_if(input.rw_operations.begin(), input.rw_operations.end(), [&](const auto &op) {
                    return op.op == rw_operation_type::stack && op.is_write && op.rw_counter + 1 == stop->rw_counter();
                });
            BOOST_REQUIRE(loaded != input.rw_operations.end());
            const zkevm_word_type expected = zkevm_word_type(0x2233) << 240;
            BOOST_CHECK_EQUAL(loaded->value, expected);

            auto [assignment, component, description] = builder.assign(input);
            BOOST_CHECK(builder.is_satisfied(assignment, {.thread_pool_size = 1}));
        }
    }
}

BOOST_AUTO_TEST_CASE(zk_evm_halts_when_return_copy_exceeds_the_child_buffer) {
    const std::array<return_data_copies, 4> tests {{{false, 0, 4, empty_copy_destination},
                                                    {true, 2, 2},
                                                    {false, 2, std::numeric_limits<zkevm_word_type>::max()},
                                                    {true, (zkevm_word_type(1) << 255) + 1, 1}}};
    for (std::size_t i = 0; i < tests.size(); ++i) {
        BOOST_TEST_CONTEXT("return copy case " << i) {
            halt_block_loader loader(tests[i]);
            zkevm_basic_input_generator trace(&loader);
            BOOST_REQUIRE(trace.get_execution_status());
            const auto input = execution_input(trace);
            const auto fault = std::find_if(input.zkevm_states.begin(), input.zkevm_states.end(), [](const auto &step) {
                return step.opcode() == opcode_to_number(zkevm_opcode::error_returndata);
            });
            BOOST_REQUIRE(fault != input.zkevm_states.end());
            const auto end = std::next(fault);
            BOOST_REQUIRE(end != input.zkevm_states.end());
            BOOST_CHECK_EQUAL(end->opcode(), opcode_to_number(zkevm_opcode::end_transaction));
            BOOST_CHECK_EQUAL(end->gas(), 0);
            BOOST_CHECK_EQUAL(end->rw_counter() - fault->rw_counter(), 4 + fault->modified_items_amount());
            BOOST_CHECK_EQUAL(fault->stack_top(), tests[i].destination);
            BOOST_CHECK_EQUAL(fault->stack_top(1), tests[i].source);
            BOOST_CHECK_EQUAL(fault->stack_top(2), tests[i].length);
            BOOST_CHECK(std::none_of(input.copy_events.begin(), input.copy_events.end(),
                                     [&](const auto &event) { return event.src_counter_2 >= fault->rw_counter(); }));
            BOOST_CHECK(std::none_of(input.rw_operations.begin(), input.rw_operations.end(), [&](const auto &op) {
                return op.rw_counter >= fault->rw_counter() &&
                       (op.op == rw_operation_type::memory || op.op == rw_operation_type::returndata);
            }));

            if (i == 0) {
                execution_builder builder(96, 8, 1, 1, 0, 128, 64, 0, 128,
                                          small::call_frame_limits {.frames = 1, .copy_rows = 16});
                auto [assignment, component, description] = builder.assign(input);
                BOOST_CHECK(builder.is_satisfied(assignment, {.thread_pool_size = 1}));
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(zk_evm_rejects_nonempty_return_copy_beyond_the_supported_memory) {
    halt_block_loader loader(return_data_copies {false, 2, 1, MAX_ZKEVM_MEMORY_SIZE - 1});
    BOOST_CHECK_THROW(zkevm_basic_input_generator {&loader}, std::invalid_argument);
}
