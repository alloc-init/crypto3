#define BOOST_TEST_MODULE blueprint_zkevm_selected_storage

#include <algorithm>
#include <boost/property_tree/json_parser.hpp>
#include <boost/test/unit_test.hpp>

#include <nil/crypto3/hash/algorithm/hash.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_byte_policy.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/babybear.hpp>
#include <nil/crypto3/algebra/fields/babybear/base_field.hpp>
#include <nil/blueprint/bbf/circuit_builder.hpp>
#include <nil/blueprint/zkevm_bbf/input_generators/basic_input_generator.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/opcode_tester.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/circuits/zkevm.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_replay_context.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_account_code.hpp>
#include "../circuit_test_fixture.hpp"

namespace {
    using namespace nil::blueprint;
    using namespace nil::blueprint::bbf;
    using namespace nil::blueprint::bbf::zkevm_small_field;
    using field = nil::crypto3::algebra::fields::babybear;
    using evm = zkevm_with_authenticated_bytecode<field, GenerationStage::assignment>;

    template<std::size_t N>
    std::array<std::uint8_t, N> hex_bytes(const std::string &encoded) {
        BOOST_REQUIRE_EQUAL(encoded.size(), 2 * N);
        std::array<std::uint8_t, N> result;
        for (std::size_t i = 0; i < N; ++i)
            result[i] = std::stoul(encoded.substr(2 * i, 2), nullptr, 16);
        return result;
    }

    class storage_loader : public opcode_tester_block_loader {
        zkevm_word_type account, slot, before;
        execution_block_context block;
        std::vector<std::uint8_t> calldata;

    public:
        storage_loader(const zkevm_opcode_tester &code, const nil_storage_change &change, execution_block_context block,
                       std::vector<std::uint8_t> data = {}) :
            opcode_tester_block_loader(code),
            account(zkevm_word_from_bytes({change.address.begin(), change.address.end()})),
            slot(zkevm_word_from_bytes({change.slot.begin(), change.slot.end()})),
            before(zkevm_word_from_bytes({change.before.rbegin(), change.before.rend()})), block(block),
            calldata(std::move(data)) {
        }
        zkevm_block load_block() override {
            auto result = opcode_tester_block_loader::load_block();
            result.number = block.number;
            result.timestamp = block.timestamp;
            return result;
        }
        std::tuple<zkevm_transaction, std::map<zkevm_word_type, zkevm_account>, std::set<zkevm_word_type>>
            load_transaction(std::size_t index) override {
            auto [tx, accounts, existing] = opcode_tester_block_loader::load_transaction(index);
            auto contract = accounts.at(tx.to);
            accounts.erase(tx.to);
            existing.erase(tx.to);
            contract.address = account;
            contract.storage[slot] = before;
            accounts[account] = std::move(contract);
            existing.insert(account);
            tx.to = account;
            tx.calldata = calldata;
            return {tx, accounts, existing};
        }
    };
}    // namespace

BOOST_GLOBAL_FIXTURE(zkEVMGlobalFixture);
static void check_selected_root(bool generate_proof, bool bind_code,
                                std::optional<std::vector<std::uint8_t>> public_calldata = std::nullopt,
                                bool bind_sender = false, bool copy_calldata = false, bool log_receipt = false) {
    const bool bind_entry = public_calldata.has_value();
    boost::property_tree::ptree fixture;
    boost::property_tree::read_json(std::string(TEST_DATA_DIR) + "nil_state_proofs.json", fixture);
    const auto &cases = fixture.get_child("replacements");
    const auto found = std::find_if(cases.begin(), cases.end(), [](const auto &row) {
        return row.second.template get<std::string>("name") == "singleton";
    });
    BOOST_REQUIRE(found != cases.end());
    const auto &replacement = found->second;
    nil_storage_change change {hex_bytes<20>(replacement.get<std::string>("before.address")),
                               hex_bytes<32>(replacement.get<std::string>("before.storage_key")),
                               hex_bytes<32>(replacement.get<std::string>("before.storage_value")),
                               hex_bytes<32>(replacement.get<std::string>("after.storage_value"))};
    std::vector<std::uint8_t> key(change.slot.begin(), change.slot.end());
    zkevm_opcode_tester code;
    std::vector<ethereum_receipt_log> logs;
    if (log_receipt) {
        code.push_opcode(zkevm_opcode::PUSH2, 0x1234u);
        code.push_opcode(zkevm_opcode::PUSH1, 0u);
        code.push_opcode(zkevm_opcode::MSTORE);
        code.push_opcode(zkevm_opcode::PUSH1, 0xabu);
        code.push_opcode(zkevm_opcode::PUSH1, 31u);
        code.push_opcode(zkevm_opcode::MSTORE8);
        for (auto count : {0u, 1u, 2u, 3u, 4u, 1u}) {
            auto &log = logs.emplace_back();
            log.address = change.address;
            log.topics.resize(count);
            for (std::size_t j = count; j > 0; --j) {
                zkevm_word_type topic = 16 * logs.size() + j;
                if (logs.size() == 2)
                    topic |= zkevm_word_type(1) << 255;
                code.push_opcode(logs.size() == 2 ? zkevm_opcode::PUSH32 : zkevm_opcode::PUSH1, topic);
                for (std::size_t k = 0; k < 32; ++k)
                    log.topics[j - 1][31 - k] = std::uint8_t((topic >> (8 * k)) & 255);
            }
            if (count == 1) {
                code.push_opcode(zkevm_opcode::PUSH1, 0u);
                code.push_opcode(zkevm_opcode::PUSH32, zkevm_word_type(1) << 250);
            } else {
                log.data = count == 0 ? ethereum_rlp::bytes {0xab, 0} : ethereum_rlp::bytes {0xab};
                code.push_opcode(zkevm_opcode::PUSH1, log.data.size());
                code.push_opcode(zkevm_opcode::PUSH1, 31u);
            }
            code.push_opcode(opcode_from_number(0xa0 + count));
        }
    }
    if (copy_calldata) {
        const auto huge = (zkevm_word_type(1) << 72) + 1;
        code.push_opcode(zkevm_opcode::PUSH1, 3u);
        code.push_opcode(zkevm_opcode::PUSH1, 1u);
        code.push_opcode(zkevm_opcode::PUSH1, 31u);
        code.push_opcode(zkevm_opcode::CALLDATACOPY);
        code.push_opcode(zkevm_opcode::PUSH1, 1u);
        code.push_opcode(zkevm_opcode::PUSH10, huge);
        code.push_opcode(zkevm_opcode::PUSH1, 31u);
        code.push_opcode(zkevm_opcode::CALLDATACOPY);
        code.push_opcode(zkevm_opcode::PUSH0);
        code.push_opcode(zkevm_opcode::PUSH10, huge);
        code.push_opcode(zkevm_opcode::DUP1);
        code.push_opcode(zkevm_opcode::CALLDATACOPY);
    }
    if (bind_sender) {
        code.push_opcode(zkevm_opcode::ORIGIN);
        code.push_opcode(zkevm_opcode::CALLER);
    }
    if (bind_entry) {
        if (log_receipt)
            code.push_opcode(zkevm_opcode::PUSH1, 0u);
        else
            code.push_opcode(zkevm_opcode::PUSH0);
        code.push_opcode(zkevm_opcode::CALLDATALOAD);
        code.push_opcode(zkevm_opcode::POP);
        code.push_opcode(zkevm_opcode::PUSH4, zkevm_word_type(1) << 25);
        code.push_opcode(zkevm_opcode::CALLDATALOAD);
        code.push_opcode(zkevm_opcode::POP);
    }
    if (log_receipt)
        code.push_opcode(zkevm_opcode::PUSH1, 0u);
    else
        code.push_opcode(zkevm_opcode::PUSH0);
    code.push_opcode(zkevm_opcode::PUSH32, key);
    code.push_opcode(zkevm_opcode::SSTORE);
    code.push_opcode(zkevm_opcode::PUSH32, key);
    code.push_opcode(zkevm_opcode::SLOAD);
    code.push_opcode(zkevm_opcode::STOP);
    const auto previous_header = hex_bytes<572>(replacement.get<std::string>("before.block_data"));
    const auto current_header = hex_bytes<572>(replacement.get<std::string>("after.block_data"));
    const auto previous_hash = hex_bytes<32>(replacement.get<std::string>("before.block_hash"));
    const auto current_hash = hex_bytes<32>(replacement.get<std::string>("after.block_hash"));
    const auto shard = replacement.get<std::uint32_t>("shard_id");
    const auto block =
        nil_verified_replay_block_context(previous_header, previous_hash, current_header, current_hash, shard);
    BOOST_REQUIRE_EQUAL(block.number, 41u);
    BOOST_REQUIRE_EQUAL(block.timestamp, 1700000123u);
    const auto calldata = public_calldata.value_or(std::vector<std::uint8_t> {});
    storage_loader loader(code, change, block, calldata);
    const auto offsets = copy_calldata ? calldata_copy_offsets::bounded : calldata_copy_offsets::native;
    zkevm_basic_input_generator trace((abstract_block_loader *)&loader, offsets, exceptional_rollback::empty_only,
                                      log_receipt ? std::optional {receipt_log_rules::ethereum_paris} : std::nullopt);
    BOOST_REQUIRE(trace.get_execution_status());

    evm::input_type input {};
    input.rlc_challenge = 7;
    input.block_context = block.limbs<field::value_type>();
    const auto bytes = change.bytes();
    input.storage_change.emplace();
    std::copy(bytes.begin(), bytes.end(), input.storage_change->begin());
    input.bytecodes = trace.bytecodes();
    input.rw_operations = trace.short_rw_operations();
    input.state_operations = trace.state_operations();
    input.copy_events = trace.copy_events();
    input.zkevm_states = trace.zkevm_states();
    input.timeline = trace.timeline();
    input.call_state_data = trace.call_state_data();
    if (log_receipt) {
        input.receipt_logs = receipt_log_fields<field::value_type>(logs);
        std::size_t index = 0;
        for (auto it = input.zkevm_states.begin(); it != input.zkevm_states.end(); ++it) {
            if (it->opcode() < 0xa0 || it->opcode() > 0xa4)
                continue;
            const auto &log = logs.at(index++);
            const auto cost = 375 * (1 + log.topics.size()) + 8 * log.data.size() + (index == 1 ? 3 : 0);
            BOOST_CHECK_EQUAL(it->gas() - std::next(it)->gas(), cost);
            BOOST_CHECK_EQUAL(std::next(it)->rw_counter() - it->rw_counter(), 2 + log.topics.size() + log.data.size());
        }
        BOOST_REQUIRE_EQUAL(index, logs.size());
    }
    constexpr std::size_t gas_limit = 30000000;
    const auto tx = std::get<0>(loader.load_transaction(0));
    const auto sender = bind_sender ? std::optional {tx.from} : std::nullopt;
    if (bind_entry)
        input.root_entry = root_call_entry_fields<field::value_type>(gas_limit, calldata, sender);
    if (bind_sender) {
        BOOST_REQUIRE(tx.from != tx.to);
        for (auto opcode : {zkevm_opcode::ORIGIN, zkevm_opcode::CALLER}) {
            const auto it = std::ranges::find_if(
                input.zkevm_states, [&](const auto &step) { return step.opcode() == opcode_to_number(opcode); });
            BOOST_REQUIRE(it != input.zkevm_states.end());
            BOOST_CHECK_EQUAL(it->additional_input(), tx.from);
            const auto write = std::ranges::find_if(input.rw_operations, [&](const auto &row) {
                return row.op == rw_operation_type::stack && row.rw_counter == it->rw_counter() && row.is_write;
            });
            BOOST_REQUIRE(write != input.rw_operations.end());
            BOOST_CHECK_EQUAL(write->value, tx.from);
        }
    }

    if (copy_calldata) {
        BOOST_REQUIRE_EQUAL(input.copy_events.size(), 2u);
        BOOST_REQUIRE_EQUAL(input.copy_events[0].length, 3u);
        BOOST_CHECK_EQUAL(input.copy_events[0].get_value(0), calldata[1]);
        BOOST_CHECK_EQUAL(input.copy_events[0].get_value(1), 0);
        BOOST_CHECK_EQUAL(input.copy_events[0].get_value(2), 0);
        BOOST_CHECK_EQUAL(input.copy_events[1].get_value(0), 0);
        const std::array<unsigned, 3> gas {12, 6, 3};
        unsigned count = 0;
        for (auto it = input.zkevm_states.begin(); it != input.zkevm_states.end(); ++it) {
            if (it->opcode() != opcode_to_number(zkevm_opcode::CALLDATACOPY))
                continue;
            BOOST_REQUIRE(count < gas.size());
            BOOST_REQUIRE(std::next(it) != input.zkevm_states.end());
            BOOST_CHECK_EQUAL(it->gas() - std::next(it)->gas(), gas[count++]);
        }
        BOOST_CHECK_EQUAL(count, gas.size());
    }

    execution_code_identity identity {}, decoy {};
    if (bind_entry) {
        const auto program = code.get_bytecode();
        using hash = nil::crypto3::hashes::keccak_1600<256>;
        const typename hash::digest_type digest = nil::crypto3::hash<hash>(program);
        identity.length = program.size();
        std::copy(digest.begin(), digest.end(), identity.keccak.begin());
        input.root_code = identity.fields<field::value_type>();
    } else if (bind_code) {
        const auto record = hex_bytes<205>(replacement.get<std::string>("before.account_value"));
        const auto program = hex_bytes<70>(replacement.get<std::string>("code"));
        BOOST_REQUIRE(std::ranges::equal(program, code.get_bytecode()));
        const auto verified = nil_account_code_inputs<nil::blueprint::bbf::nil_byte_policy::field_type>(
            previous_header, previous_hash, shard, change.address, record, program.size(), program);
        identity = verified.execution_code;
        BOOST_REQUIRE(identity.keccak == hex_bytes<32>(replacement.get<std::string>("code_keccak")));
        input.root_code = identity.fields<field::value_type>();
    }
    const bool include_decoy = bind_code && !bind_entry;
    if (include_decoy) {
        // An equally long, correctly hashed program is available as code ID 1.
        // Execute code ID 2 so a prover cannot select an unrelated valid summary.
        auto other = code.get_bytecode();
        other.back() = static_cast<std::uint8_t>(opcode_to_number(zkevm_opcode::INVALID));
        using hash = nil::crypto3::hashes::keccak_1600<256>;
        const typename hash::digest_type digest = nil::crypto3::hash<hash>(other);
        decoy.length = other.size();
        std::copy(digest.begin(), digest.end(), decoy.keccak.begin());
        input.bytecodes = {};
        input.bytecodes.new_buffer(other);
        input.bytecodes.new_buffer(code.get_bytecode());
    }

    auto mode = bind_code ? storage_proof_mode::selected_slot_with_root_code : storage_proof_mode::selected_slot;
    if (bind_sender)
        mode = storage_proof_mode::selected_slot_with_root_code_and_sender;
    using n = std::size_t;
    circuit_builder<field, zkevm_with_authenticated_bytecode, n, n, n, n, n, n, n, n, n, n, n, call_frame_limits, n,
                    block_context_mode, storage_proof_mode, std::optional<n>>
        builder(log_receipt   ? 192 :
                copy_calldata ? 96 :
                bind_entry    ? 48 :
                                32,
                copy_calldata ? 4 : 2, 1, 1, 0,
                include_decoy ? 144 :
                bind_entry    ? code.get_bytecode().size() + 2 :
                                72,
                20,
                log_receipt   ? code.get_bytecode().size() / 136 + 1 :
                include_decoy ? 2 :
                                1,
                include_decoy ? 3 : 2, 0,
                log_receipt   ? 256 :
                copy_calldata ? 128 :
                bind_entry    ? 64 :
                                40,
                {.copy_rows = copy_calldata ? 7u : 1u,
                 .receipt_logs = log_receipt ? std::optional {receipt_log_shapes(logs)} : std::nullopt,
                 .log_rules = receipt_log_rules::ethereum_paris},
                0, block_context_mode::public_input, mode,
                bind_entry ? std::optional<n> {calldata.size()} : std::nullopt);
    {
        auto [assignment, component, desc] = builder.assign(input);
        auto expected = bind_code ?
                            selected_storage_code_public_inputs<field>(input.rlc_challenge, change, identity, block) :
                            selected_storage_public_inputs<field>(input.rlc_challenge, change, block);
        if (bind_entry)
            expected[0].insert(expected[0].end(), input.root_entry->begin(), input.root_entry->end());
        if (log_receipt)
            expected[0].insert(expected[0].end(), input.receipt_logs->begin(), input.receipt_logs->end());
        BOOST_REQUIRE_EQUAL(expected[0].size(), bind_entry ? 156 + calldata.size() + (bind_sender ? 10 : 0) +
                                                                 (log_receipt ? input.receipt_logs->size() : 0) :
                                                bind_code ? 154 :
                                                            137);
        const auto replacement_inputs = nil_verified_storage_replacement_inputs<field>(
            previous_header, previous_hash, current_header, current_hash, shard, change);
        BOOST_REQUIRE_EQUAL(replacement_inputs[0].size(), 180);
        BOOST_CHECK(
            std::equal(replacement_inputs[0].begin() + 64, replacement_inputs[0].end(), expected[0].begin() + 21));
        BOOST_CHECK(std::equal(expected[0].begin(), expected[0].end(), assignment.public_input(0).begin()));
        BOOST_REQUIRE(builder.is_satisfied(assignment, {.thread_pool_size = 2}));
        if (log_receipt) {
            std::size_t next = 0;
            while (next < 192 && assignment.witness(3, next) != opcode_to_number(zkevm_opcode::LOG0))
                ++next;
            BOOST_REQUIRE_LT(next + 2, 192);
            next += 2;    // The two-row LOG0 is followed by a PUSH32.
            const auto honest_gas = std::size_t(assignment.witness(4, next).to_integral());
            const auto wrong_gas = honest_gas + 3;    // Omit LOG0's one-word memory expansion.
            BOOST_REQUIRE(assignment.witness(3, next) == opcode_to_number(zkevm_opcode::PUSH32));
            assignment.witness(4, next) = wrong_gas;
            assignment.witness(8, next) = wrong_gas / 65536;
            assignment.witness(9, next) = wrong_gas % 65536;
            BOOST_CHECK(!builder.is_satisfied(assignment, {.thread_pool_size = 2}));
            assignment.witness(4, next) = honest_gas;
            assignment.witness(8, next) = honest_gas / 65536;
            assignment.witness(9, next) = honest_gas % 65536;
        }
        if (generate_proof) {
            using proof_field = nil::crypto3::algebra::fields::babybear_fp4;
            auto statement = bind_code ? selected_storage_code_public_inputs<proof_field>(7, change, identity, block) :
                                         selected_storage_public_inputs<proof_field>(7, change, block);
            if (bind_entry) {
                const auto suffix = root_call_entry_fields<proof_field::value_type>(gas_limit, calldata, sender);
                statement[0].insert(statement[0].end(), suffix.begin(), suffix.end());
            }
            if (log_receipt) {
                const auto suffix = receipt_log_fields<proof_field::value_type>(logs);
                statement[0].insert(statement[0].end(), suffix.begin(), suffix.end());
            }
            auto altered = statement;
            altered[0].back() += 1;
            std::cout << "Selected storage proof witnesses=" << desc.witness_columns << " rows=" << desc.rows_amount
                      << " public_fields=" << statement[0].size() << std::endl;
            BOOST_REQUIRE(check_proof<proof_field>(builder.get_circuit(), assignment, desc,
                                                   {{statement, true}, {altered, false}}));
        }
    }
    if (log_receipt) {
        const auto honest = logs;
        auto rejected = [&] {
            input.receipt_logs = receipt_log_fields<field::value_type>(logs);
            auto [invalid, forged, description] = builder.assign(input);
            BOOST_CHECK(!builder.is_satisfied(invalid, {.thread_pool_size = 2}));
            logs = honest;
        };
        logs[0].address[0] ^= 0x80;
        rejected();
        logs[1].topics[0][0] ^= 0x80;
        rejected();
        std::swap(logs[1], logs[5]);    // Equal shapes, different execution order.
        rejected();
        logs[0].data[0] ^= 1;
        rejected();
        input.receipt_logs = receipt_log_fields<field::value_type>(logs);
        input.receipt_logs->front() -= 1;
        auto [shortened, fewer_logs, desc] = builder.assign(input);
        BOOST_CHECK(!builder.is_satisfied(shortened, {.thread_pool_size = 2}));
        input.receipt_logs = receipt_log_fields<field::value_type>(logs);
        for (auto op : {rw_operation_type::memory, rw_operation_type::stack}) {
            auto extra = input;
            const auto prior = std::ranges::find_if(extra.rw_operations,
                                                    [&](const auto &row) { return row.op == op && row.is_write; });
            BOOST_REQUIRE(prior != extra.rw_operations.end());
            auto write = *prior;
            write.rw_counter = extra.timeline.back().rw_id + 1;
            extra.rw_operations.push_back(write);
            std::sort(extra.rw_operations.begin(), extra.rw_operations.end());
            extra.timeline.push_back({write.rw_counter, op, write.internal_counter});
            auto [unattached, extra_write, description] = builder.assign(extra);
            BOOST_CHECK(!builder.is_satisfied(unattached, {.thread_pool_size = 2}));
        }
        return;
    }
    if (copy_calldata) {
        const auto event = input.copy_events[0];
        auto copy_write = std::ranges::find_if(input.rw_operations, [&](const auto &row) {
            return row.op == rw_operation_type::memory && row.is_write && row.rw_counter == event.dst_counter_2;
        });
        BOOST_REQUIRE(copy_write != input.rw_operations.end());
        copy_write->value += 1;
        const auto [wrong_memory, c1, d1] = builder.assign(input);
        BOOST_CHECK(!builder.is_satisfied(wrong_memory, {.thread_pool_size = 2}));
        copy_write->value -= 1;
        input.copy_events[0].src_counter_1 += 1;
        const auto [wrong_offset, c2, d2] = builder.assign(input);
        BOOST_CHECK(!builder.is_satisfied(wrong_offset, {.thread_pool_size = 2}));
        // Forge the same byte at both ends of a copy and in the copy event.
        // The source is in the zero-padded suffix of verifier-supplied calldata.
        const auto padding = input.copy_events[1];
        input.copy_events[0] = event;
        auto substituted = calldatacopy_copy_event(std::size_t(padding.source_id), padding.src_counter_1,
                                                   padding.dst_counter_1, padding.src_counter_2, padding.length);
        substituted.push_byte(0x55);
        input.copy_events[1] = substituted;
        for (auto &row : input.rw_operations) {
            if ((row.op == rw_operation_type::calldata && row.rw_counter == padding.src_counter_2 && !row.is_write) ||
                (row.op == rw_operation_type::memory && row.rw_counter == padding.dst_counter_2 && row.is_write)) {
                row.value = 0x55;
            }
        }
        const auto [wrong_padding, c3, d3] = builder.assign(input);
        BOOST_CHECK(!builder.is_satisfied(wrong_padding, {.thread_pool_size = 2}));
        return;
    }
    if (bind_entry) {
        // A nonzero byte substitution has exactly the same intrinsic gas cost.
        std::vector<std::size_t> indices {1};
        if (calldata.size() >= 2)
            indices.push_back(3);
        if (bind_sender)
            indices.push_back(input.root_entry->size() - 1);
        for (auto index : indices) {
            input.root_entry->at(index) += 1;
            auto [altered, component, desc] = builder.assign(input);
            BOOST_CHECK(!builder.is_satisfied(altered, {.thread_pool_size = 2}));
            input.root_entry->at(index) -= 1;
        }
        if (bind_sender) {
            for (auto opcode : {zkevm_opcode::ORIGIN, zkevm_opcode::CALLER}) {
                const auto step = std::ranges::find_if(
                    input.zkevm_states, [&](const auto &row) { return row.opcode() == opcode_to_number(opcode); });
                const auto write = std::ranges::find_if(input.rw_operations, [&](const auto &row) {
                    return row.op == rw_operation_type::stack && row.rw_counter == step->rw_counter() && row.is_write;
                });
                // Keep the opcode witness and its stack write consistent with each other.
                const auto honest = *step;
                zkevm_state forged(honest.call_id(), honest.bytecode_hash(), honest.pc(), honest.opcode(),
                                   honest.stack_size(), honest.memory_size(), honest.gas(), honest.rw_counter());
                forged.load_word_field(zkevm_state_word_field::additional_input, tx.to);
                *step = std::move(forged);
                write->value = tx.to;
                auto [wrong_sender, component, desc] = builder.assign(input);
                BOOST_CHECK(!builder.is_satisfied(wrong_sender, {.thread_pool_size = 2}));
                write->value = tx.from;
                *step = honest;
            }
        }
        // A genuine CALLDATALOAD reads all 32 offsets, padding the suffix with zeros.
        auto tail = std::find_if(input.rw_operations.begin(), input.rw_operations.end(), [](const auto &op) {
            return op.op == rw_operation_type::calldata && !op.is_write && op.address == 31;
        });
        BOOST_REQUIRE(tail != input.rw_operations.end());
        BOOST_REQUIRE(tail->value == 0);
        tail->value = 1;
        auto [padded, component, desc] = builder.assign(input);
        BOOST_CHECK(!builder.is_satisfied(padded, {.thread_pool_size = 2}));
        tail->value = 0;
        input.root_entry->pop_back();
        BOOST_CHECK_THROW(builder.assign(input), std::invalid_argument);
        return;
    }
    if (bind_code) {
        input.root_code = decoy.fields<field::value_type>();
        auto [different, c1, d1] = builder.assign(input);
        BOOST_CHECK(!builder.is_satisfied(different, {.thread_pool_size = 2}));
        input.root_code = identity.fields<field::value_type>();
        input.root_code->at(0) += 1;
        auto [longer, c2, d2] = builder.assign(input);
        BOOST_CHECK(!builder.is_satisfied(longer, {.thread_pool_size = 2}));
        return;
    }
    for (auto offset : {20, 52, 84}) {
        input.storage_change->at(offset) += 1;
        auto [assignment, component, desc] = builder.assign(input);
        BOOST_CHECK(!builder.is_satisfied(assignment, {.thread_pool_size = 2}));
        input.storage_change->at(offset) -= 1;
    }

    // A genuine reverted SSTORE restores the prior slot value. This profile requires success.
    zkevm_opcode_tester reverted;
    reverted.push_opcode(zkevm_opcode::PUSH0);
    reverted.push_opcode(zkevm_opcode::PUSH32, key);
    reverted.push_opcode(zkevm_opcode::SSTORE);
    reverted.push_opcode(zkevm_opcode::PUSH0);
    reverted.push_opcode(zkevm_opcode::PUSH0);
    reverted.push_opcode(zkevm_opcode::REVERT);
    storage_loader reverting_loader(reverted, change, block);
    zkevm_basic_input_generator reverting_trace((abstract_block_loader *)&reverting_loader);
    BOOST_REQUIRE(reverting_trace.get_execution_status());
    change.after = change.before;
    const auto restored = change.bytes();
    std::copy(restored.begin(), restored.end(), input.storage_change->begin());
    input.bytecodes = reverting_trace.bytecodes();
    input.rw_operations = reverting_trace.short_rw_operations();
    input.copy_events = reverting_trace.copy_events();
    input.state_operations = reverting_trace.state_operations();
    input.zkevm_states = reverting_trace.zkevm_states();
    input.timeline = reverting_trace.timeline();
    input.call_state_data = reverting_trace.call_state_data();
    auto [assignment, component, desc] = builder.assign(input);
    BOOST_CHECK(!builder.is_satisfied(assignment, {.thread_pool_size = 2}));
}

BOOST_FIXTURE_TEST_CASE(singleton_existing_slot_matches_sstore_and_sload, CircuitTestFixture) {
    check_selected_root(generate_proof, false);
}

BOOST_FIXTURE_TEST_CASE(singleton_root_account_executes_its_public_code, CircuitTestFixture) {
    check_selected_root(generate_proof, true);
}

BOOST_FIXTURE_TEST_CASE(public_root_message_call_gas_and_calldata, CircuitTestFixture) {
    check_selected_root(generate_proof, true, std::vector<std::uint8_t> {0, 0xab, 0, 0xcd});
}

BOOST_FIXTURE_TEST_CASE(public_root_message_call_empty_calldata, CircuitTestFixture) {
    check_selected_root(generate_proof, true, std::vector<std::uint8_t> {});
}

BOOST_FIXTURE_TEST_CASE(root_caller_and_origin_match_public_sender, CircuitTestFixture) {
    check_selected_root(generate_proof, true, std::vector<std::uint8_t> {}, true);
    BOOST_CHECK_THROW(root_call_entry_fields<field::value_type>(21000, {}, zkevm_word_type(1) << 160),
                      std::invalid_argument);
}

BOOST_FIXTURE_TEST_CASE(root_calldatacopy_binds_bytes_offsets_gas_and_padding, CircuitTestFixture) {
    check_selected_root(generate_proof, true, std::vector<std::uint8_t> {0xab, 0xcd}, false, true);
}

BOOST_FIXTURE_TEST_CASE(root_execution_matches_ordered_receipt_logs, CircuitTestFixture) {
    check_selected_root(generate_proof, true, std::vector<std::uint8_t> {}, false, false, true);
}

BOOST_AUTO_TEST_CASE(root_log_trace_checks_full_width_ranges_and_gas_before_allocating_memory) {
    const zkevm_word_type huge = zkevm_word_type(1) << 250;
    for (const auto &[offset, length, available, success] :
         std::vector<std::tuple<zkevm_word_type, zkevm_word_type, std::size_t, bool>> {{0, 1, 386, true},
                                                                                       {0, 1, 385, false},
                                                                                       {huge, 1, 100000, false},
                                                                                       {0, huge, 100000, false},
                                                                                       {huge, 0, 375, true}}) {
        zkevm_opcode_tester code;
        code.push_opcode(zkevm_opcode::PUSH32, length);
        code.push_opcode(zkevm_opcode::PUSH32, offset);
        code.push_opcode(zkevm_opcode::LOG0);
        code.push_opcode(zkevm_opcode::STOP);
        opcode_tester_block_loader loader(code, 21000 + 6 + available);
        zkevm_basic_input_generator trace((abstract_block_loader *)&loader);
        BOOST_CHECK_EQUAL(trace.get_execution_status(), success);
    }
}

BOOST_AUTO_TEST_CASE(receipt_logs_enforce_the_selected_protocol_limits) {
    using rules = receipt_log_rules;
    for (auto protocol : {rules::nil_evmpp, rules::ethereum_paris}) {
        for (auto [count, length] :
             std::array<std::pair<std::size_t, std::size_t>, 4> {{{1, 6000}, {1, 6001}, {1000, 0}, {1001, 0}}}) {
            const bool allowed = protocol == rules::ethereum_paris || (length <= 6000 && count <= 1000);
            zkevm_opcode_tester code;
            for (std::size_t i = 0; i < count; ++i) {
                code.push_opcode(zkevm_opcode::PUSH2, length);
                code.push_opcode(zkevm_opcode::PUSH1, 0u);
                code.push_opcode(zkevm_opcode::LOG0);
            }
            code.push_opcode(zkevm_opcode::STOP);
            opcode_tester_block_loader loader(code, 1'000'000);
            zkevm_basic_input_generator trace((abstract_block_loader *)&loader, calldata_copy_offsets::native,
                                              exceptional_rollback::empty_only, protocol);
            BOOST_CHECK_EQUAL(trace.get_execution_status(), allowed);
            call_frame_limits limits;
            limits.receipt_logs.emplace(count, ethereum_receipt_log_shape {0, length});
            limits.log_rules = protocol;
            auto configure = [&] {
                return evm::get_minimal_requirements(8192, 1, 1, 1, 0, 8192, 20, 64, 2, 0, 16384, limits, 0,
                                                     block_context_mode::public_input,
                                                     storage_proof_mode::selected_slot_with_root_code, 0);
            };
            if (allowed)
                BOOST_CHECK_NO_THROW(configure());
            else
                BOOST_CHECK_THROW(configure(), std::invalid_argument);
        }
        zkevm_opcode_tester code;
        code.push_opcode(zkevm_opcode::PUSH0);
        code.push_opcode(zkevm_opcode::STOP);
        opcode_tester_block_loader loader(code, 30000);
        zkevm_basic_input_generator trace((abstract_block_loader *)&loader, calldata_copy_offsets::native,
                                          exceptional_rollback::empty_only, protocol);
        BOOST_CHECK_EQUAL(trace.get_execution_status(), protocol == rules::nil_evmpp);
    }
}

BOOST_AUTO_TEST_CASE(calldatacopy_out_of_gas_checks_the_instruction_and_operands) {
    using size = std::size_t;
    circuit_builder<field, zkevm_with_authenticated_bytecode, size, size, size, size, size, size, size, size, size,
                    size, size>
        builder(40, 4, 3, 2, 0, 80, 24, 1, 2, 0, 64);
    const auto huge = (zkevm_word_type(1) << 200) + 1;
    const std::array<std::pair<zkevm_word_type, zkevm_word_type>, 3> ranges {{{0, 1}, {huge, 1}, {0, huge}}};
    for (const auto &[destination, length] : ranges) {
        zkevm_opcode_tester code;
        code.push_opcode(zkevm_opcode::PUSH32, length);
        code.push_opcode(zkevm_opcode::PUSH0);
        code.push_opcode(zkevm_opcode::PUSH32, destination);
        code.push_opcode(zkevm_opcode::CALLDATACOPY);
        code.push_opcode(zkevm_opcode::STOP);
        opcode_tester_block_loader loader(code, 21000 + 8 + 8);
        zkevm_basic_input_generator trace((abstract_block_loader *)&loader, calldata_copy_offsets::bounded);
        BOOST_REQUIRE(trace.get_execution_status());
        BOOST_REQUIRE(trace.copy_events().empty());
        evm::input_type input {};
        input.rlc_challenge = 7;
        input.bytecodes = trace.bytecodes();
        input.rw_operations = trace.short_rw_operations();
        input.copy_events = trace.copy_events();
        input.state_operations = trace.state_operations();
        input.zkevm_states = trace.zkevm_states();
        input.timeline = trace.timeline();
        const auto step = std::ranges::find_if(input.zkevm_states, [](const auto &row) {
            return row.opcode() == opcode_to_number(zkevm_opcode::error_calldatacopy);
        });
        BOOST_REQUIRE(step != input.zkevm_states.end());
        BOOST_REQUIRE(std::next(step) != input.zkevm_states.end());
        BOOST_CHECK_EQUAL(step->gas(), 8u);
        BOOST_CHECK_EQUAL(std::next(step)->gas(), 0u);
        BOOST_CHECK_EQUAL(std::next(step)->rw_counter(), step->rw_counter() + 3);
        BOOST_CHECK_EQUAL(std::next(step)->opcode(), opcode_to_number(zkevm_opcode::end_transaction));
        auto [honest, c1, d1] = builder.assign(input);
        BOOST_REQUIRE(builder.is_satisfied(honest, {.thread_pool_size = 2}));

        if (destination == 0 && length == 1) {
            // A CODECOPY fault has precisely the same operands, price and state transitions.
            zkevm_state wrong(step->call_id(), step->bytecode_hash(), step->pc(),
                              opcode_to_number(zkevm_opcode::error_codecopy), step->stack_size(), step->memory_size(),
                              step->gas(), step->rw_counter());
            wrong.load_stack({length, 0, destination}, 3);
            wrong.load_size_t_field(zkevm_state_size_t_field::depth, step->depth());
            *step = std::move(wrong);
            auto [other_opcode, c2, d2] = builder.assign(input);
            BOOST_CHECK(!builder.is_satisfied(other_opcode, {.thread_pool_size = 2}));
        }
    }
}
