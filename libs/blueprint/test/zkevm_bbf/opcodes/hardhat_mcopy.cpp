#define BOOST_TEST_MODULE blueprint_zkevm_hardhat_mcopy

#include <boost/test/unit_test.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/opcode_tester.hpp>
#include "hardhat_mcopy_fixture.hpp"

using namespace nil::blueprint;
using namespace nil::blueprint::bbf;

BOOST_AUTO_TEST_CASE(checked_hardhat_replay_matches_pinned_nil_memory_snapshots) {
    for (const auto &[id, example] : mcopy_fixture::oracle_cases()) {
        const auto name = example.get<std::string>("name");
        BOOST_TEST_CONTEXT(name) {
            const auto capture = mcopy_fixture::capture(example);
            const zkevm_hardhat_input_generator trace(capture);
            const auto states = trace.zkevm_states();
            const auto events = trace.copy_events();
            const auto &steps = example.get_child("structLogs");
            const auto executed = std::find_if(steps.begin(), steps.end(), [](const auto &row) {
                return row.second.template get<std::string>("op") == "MCOPY";
            });
            if (executed == steps.end()) {
                BOOST_CHECK(events.empty());
                BOOST_CHECK_NO_THROW(zkevm_hardhat_input_generator(capture, evm_execution_protocol::ethereum_paris));
                continue;
            }
            BOOST_CHECK_THROW(zkevm_hardhat_input_generator(capture, evm_execution_protocol::ethereum_paris),
                              std::invalid_argument);
            const bool failed = example.get_optional<std::string>("error").has_value();
            const auto expected = failed ? zkevm_opcode::error_mcopy : zkevm_opcode::MCOPY;
            const auto step = std::find_if(
                states.begin(), states.end(), [&](const auto &s) { return s.opcode() == opcode_to_number(expected); });
            BOOST_REQUIRE(step != states.end() && std::next(step) != states.end());
            BOOST_CHECK_EQUAL(step->gas(), executed->second.get<unsigned>("gas"));
            const auto length = std::size_t(step->stack_top(2));
            if (failed || length == 0)
                BOOST_CHECK(events.empty());
            else {
                BOOST_REQUIRE_EQUAL(events.size(), 1);
                const auto &event = events.front();
                BOOST_CHECK_EQUAL(event.src_counter_1, std::size_t(step->stack_top(1)));
                BOOST_CHECK_EQUAL(event.dst_counter_1, std::size_t(step->stack_top()));
                BOOST_CHECK_EQUAL(event.src_counter_2, step->rw_counter() + 3);
                BOOST_CHECK_EQUAL(event.dst_counter_2, event.src_counter_2 + length);
                BOOST_REQUIRE_EQUAL(event.length, length);
                const auto before = byte_vector_from_ptree(executed->second.get_child("memory"));
                for (std::size_t i = 0; i < length; ++i) {
                    const auto src = event.src_counter_1 + i;
                    BOOST_CHECK_EQUAL(event.get_value(i), src < before.size() ? before[src] : 0);
                }
            }
            BOOST_CHECK_EQUAL(std::next(step)->gas(),
                              failed ? 0u : step->gas() - executed->second.get<unsigned>("gasCost"));
        }
    }
}

BOOST_AUTO_TEST_CASE(inconsistent_hardhat_captures_are_rejected) {
    const auto examples = mcopy_fixture::oracle_cases();
    for (int alteration = 0; alteration < 7; ++alteration) {
        auto capture = mcopy_fixture::capture(examples.front().second);
        auto &steps = capture.get_child("0x456.transactions.0x123.trace.structLogs");
        auto last = std::prev(steps.end());
        auto &copy = std::prev(last)->second;
        if (alteration == 0)
            copy.put("gasCost", 7);
        if (alteration == 1)
            copy.get_child("memory").front().second.data()[0] = 'f';
        if (alteration == 2)
            last->second.get_child("memory").front().second.data()[62] = 'f';
        if (alteration == 3)
            copy.get_child("stack").front().second.data()[0] = 'f';
        if (alteration == 4)
            copy.get_child("stack").front().second.data().insert(0, "0");
        if (alteration == 5)
            last->second.get_child("memory").front().second.data().pop_back();
        if (alteration == 6)
            steps.erase(last);
        BOOST_CHECK_THROW((void)zkevm_hardhat_input_generator {capture}, std::invalid_argument);
    }
}

BOOST_AUTO_TEST_CASE(nonempty_ranges_above_the_prover_capacity_are_rejected) {
    const zkevm_word_type high = zkevm_word_type(1) << 255;
    for (const auto &operands : std::vector<std::array<zkevm_word_type, 3>> {{1, high, 0},
                                                                             {1, 0, high},
                                                                             {high, 0, 0},
                                                                             {2, MAX_ZKEVM_MEMORY_SIZE - 1, 0},
                                                                             {2, 0, MAX_ZKEVM_MEMORY_SIZE - 1}}) {
        zkevm_opcode_tester code;
        for (const auto &word : operands)
            code.push_opcode(zkevm_opcode::PUSH32, word);
        code.push_opcode(zkevm_opcode::MCOPY);
        code.push_opcode(zkevm_opcode::STOP);
        opcode_tester_block_loader loader(code, 100000);
        BOOST_CHECK_THROW((void)zkevm_basic_input_generator((abstract_block_loader *)&loader), std::length_error);
    }
}

BOOST_AUTO_TEST_CASE(legacy_blocks_carry_storage_and_explicit_snapshots_replace_it) {
    using mcopy_fixture::ptree;
    auto storage_steps = [](unsigned initial, unsigned write_cost) {
        ptree steps;
        auto row = [&](unsigned pc, const char *op, unsigned gas, std::initializer_list<unsigned> stack) {
            ptree step, words;
            step.put("pc", pc);
            step.put("op", op);
            step.put("depth", 1);
            step.put("gas", gas);
            for (auto word : stack) {
                ptree value;
                value.put_value(word);
                words.push_back({"", value});
            }
            step.add_child("stack", words);
            step.add_child("memory", ptree {});
            steps.push_back({"", step});
        };
        row(0, "PUSH1", 50000, {});
        row(2, "SLOAD", 49997, {0});
        row(3, "PUSH1", 47897, {initial});
        row(5, "PUSH1", 47894, {initial, 1});
        row(7, "SSTORE", 47891, {initial, 1, 0});
        row(8, "STOP", 47891 - write_cost, {initial});
        return steps;
    };
    for (const int replacement : {-1, 7, 0}) {
        ptree wrapper, first, second, accounts, account, tx;
        account.put("address", "0x100");
        account.put("balance", "0x0");
        account.put("nonce", "0x0");
        account.put("bytecode", "0x600054600160005500");
        account.put_child("storage", ptree {});
        accounts.add_child("0x100", account);
        wrapper.add_child("accounts", accounts);
        wrapper.add_child("eth_accounts", ptree {});
        // Only the fields consumed by the old wrapper are present.
        tx.put("tx.to", "0x100");
        tx.put("tx.from", "0x200");
        tx.put("tx.data", "0x");
        tx.put_child("trace.structLogs", storage_steps(0, 20000));
        first.add_child("transactions.0xa", tx);
        if (replacement < 0)
            tx.put_child("trace.structLogs", storage_steps(1, 100));
        else if (replacement == 7) {
            accounts.put("0x100.storage.0x0", "0x7");
            second.add_child("accounts", accounts);
            tx.put_child("trace.structLogs", storage_steps(7, 2900));
        } else {
            // An explicitly empty snapshot removes the contract as well as its slot.
            second.add_child("accounts", ptree {});
            auto stop = storage_steps(0, 0).front().second;
            stop.put("op", "STOP");
            ptree steps;
            steps.push_back({"", stop});
            tx.put_child("trace.structLogs", steps);
        }
        second.add_child("transactions.0xb", tx);
        wrapper.add_child("blocks.0x1", first);
        wrapper.add_child("blocks.0x2", second);
        const zkevm_hardhat_input_generator trace(wrapper);
        std::vector<zkevm_word_type> loaded;
        for (const auto &step : trace.zkevm_states())
            if (step.opcode() == opcode_to_number(zkevm_opcode::SLOAD))
                loaded.push_back(step.storage(0));
        const std::vector<zkevm_word_type> expected = replacement == 0 ?
                                                          std::vector<zkevm_word_type> {0} :
                                                          std::vector<zkevm_word_type> {0, replacement < 0 ? 1 : 7};
        BOOST_CHECK(loaded == expected);
    }
}
