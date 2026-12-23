#define BOOST_TEST_MODULE blueprint_zkevm_nil_evmpp_entry

#include <optional>

#include <boost/algorithm/hex.hpp>
#include <boost/property_tree/json_parser.hpp>
#include <boost/test/unit_test.hpp>
#include <nil/blueprint/zkevm_bbf/input_generators/basic_input_generator.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/nil_evmpp_entry.hpp>

namespace {
    using namespace nil::blueprint;
    using namespace nil::blueprint::bbf;
    using bytes = std::vector<std::uint8_t>;

    bytes decode(const std::string &text) {
        bytes out;
        boost::algorithm::unhex(text, std::back_inserter(out));
        return out;
    }

    class block_loader : public abstract_block_loader {
        bool available = true;

    public:
        zkevm_transaction tx {};
        bytes code {0};
        std::map<zkevm_word_type, zkevm_word_type> recipient_storage;
        std::uint64_t initial_sender_balance = 1000000;
        bool are_there_more_blocks() override {
            return available;
        }
        zkevm_block load_block() override {
            available = false;
            zkevm_block block {};
            block.tx_amount = 1;
            return block;
        }
        std::tuple<zkevm_transaction, std::map<zkevm_word_type, zkevm_account>, std::set<zkevm_word_type>>
            load_transaction(std::size_t) override {
            std::map<zkevm_word_type, zkevm_account> state;
            state[tx.from].balance = initial_sender_balance;
            state[tx.to].bytecode = code;
            state[tx.to].storage = recipient_storage;
            return {tx, state, {tx.from, tx.to}};
        }
        std::tuple<zkevm_word_type, std::size_t, bytes> compute_precompile(zkevm_word_type, bytes) override {
            throw std::logic_error("unexpected precompile");
        }
    };
    class observed_evm : public zkevm_basic_evm {
    public:
        using zkevm_basic_evm::zkevm_basic_evm;
        std::optional<std::size_t> first_frame_gas;
        std::optional<std::size_t> gas_after_program;
        std::optional<std::size_t> storage_write_gas;
        std::optional<zkevm_word_type> stored_value;
        zkevm_word_type sender_balance() const {
            return _accounts_current_state.at(tx.from).balance;
        }
        void execute_transaction() override {
            first_frame_gas = gas;
            zkevm_basic_evm::execute_transaction();
            gas_after_program = gas;
        }
        void sstore() override {
            const auto key = stack.back();
            const auto before = gas;
            zkevm_basic_evm::sstore();
            storage_write_gas = before - gas;
            stored_value = _accounts_current_state.at(call_context_address).storage.at(key);
        }
    };

    std::pair<nil_evmpp_entry_report, boost::property_tree::ptree> load_first_delivery(const std::string &name,
                                                                                       block_loader &loader) {
        boost::property_tree::ptree fixture;
        boost::property_tree::read_json(std::string(TEST_DATA_DIR) + "nil_execution_block/" + name + ".json", fixture);
        const auto tx = decode(fixture.get_child("inbound").front().second.data());
        const auto receipt = decode(fixture.get_child("receipts").front().second.data());
        const auto header = decode(fixture.get<std::string>("header"));
        const auto entry = inspect_nil_evmpp_entry(header, tx, receipt);
        const auto shape = nil_transaction_shape::parse(tx);
        const auto &step = fixture.get_child("steps").front().second;
        loader.code = decode(step.get<std::string>("code"));
        if (const auto key = step.get_optional<std::string>("storage_key")) {
            loader.recipient_storage[zkevm_word_from_bytes(decode(*key))] =
                zkevm_word_from_bytes(decode(step.get<std::string>("storage_before")));
        }
        loader.initial_sender_balance = 10000000;
        loader.tx.to = zkevm_word_from_bytes(bytes(tx.begin() + shape.to_offset, tx.begin() + shape.to_offset + 20));
        loader.tx.from = zkevm_word_from_bytes(bytes(tx.begin() + 73, tx.begin() + 93));
        auto little_word = [](auto data) { return zkevm_word_from_bytes(bytes(data.rbegin(), data.rend())); };
        loader.tx.gasprice =
            little_word(std::span(header).subspan(nil_block_data_roots<std::uint8_t>::gas_price_start, 32));
        loader.tx.value = little_word(std::span(tx).subspan(133, 32));
        loader.tx.gas = entry.gas_limit;
        loader.tx.calldata.assign(tx.begin() + shape.fixed_size, tx.begin() + shape.fixed_size + shape.data_size);
        return {entry, step};
    }
}    // namespace

BOOST_AUTO_TEST_CASE(same_arithmetic_program_under_both_transaction_rules) {
    block_loader loader;
    const auto entry = load_first_delivery("block", loader).first;
    observed_evm evm(&loader);
    evm.execute_blocks();
    BOOST_REQUIRE(evm.get_execution_status());
    BOOST_REQUIRE(evm.first_frame_gas && evm.gas_after_program);
    BOOST_CHECK_EQUAL(*evm.first_frame_gas - *evm.gas_after_program, entry.receipt_gas_used);
    BOOST_CHECK_EQUAL(loader.tx.gas - *evm.gas_after_program, 21011u);
    BOOST_CHECK_EQUAL(entry.receipt_gas_used, 11u);
}

BOOST_AUTO_TEST_CASE(first_nonzero_storage_replacement_under_both_transaction_rules) {
    block_loader loader;
    const auto [entry, step] = load_first_delivery("storage_block", loader);
    BOOST_REQUIRE_EQUAL(entry.gas_limit, 30000u);
    observed_evm evm(&loader);
    evm.execute_blocks();
    BOOST_REQUIRE(evm.get_execution_status());
    BOOST_REQUIRE(evm.storage_write_gas && evm.stored_value && evm.first_frame_gas && evm.gas_after_program);
    BOOST_CHECK(*evm.stored_value == zkevm_word_from_bytes(decode(step.get<std::string>("storage_after"))));
    BOOST_CHECK_EQUAL(*evm.storage_write_gas, 5000u);
    BOOST_CHECK_EQUAL(entry.receipt_gas_used, 108u);
    const auto vm_gas = *evm.first_frame_gas - *evm.gas_after_program;
    BOOST_CHECK_EQUAL(vm_gas, 5008u);
    BOOST_CHECK_EQUAL(loader.tx.gas - *evm.gas_after_program, entry.intrinsic_gas + vm_gas);
}

BOOST_AUTO_TEST_CASE(checked_intrinsic_gas_is_used_by_the_block_runner) {
    block_loader valid;
    valid.tx.from = 0x100;
    valid.tx.to = 0x200;
    valid.tx.gasprice = 1;
    valid.tx.calldata = {0, 0x55};
    valid.tx.account_access_list.insert(9);
    valid.tx.storage_access_list.insert({9, 2});
    constexpr std::uint64_t total = 21000 + 4 + 16 + 2400 + 1900;
    valid.tx.gas = total + 7;
    observed_evm evm(&valid);
    evm.execute_blocks();
    BOOST_REQUIRE(evm.get_execution_status());
    BOOST_REQUIRE(evm.first_frame_gas.has_value());
    BOOST_CHECK_EQUAL(*evm.first_frame_gas, 7u);

    block_loader short_gas;
    short_gas.tx = valid.tx;
    short_gas.tx.gas = total - 1;
    observed_evm rejected(&short_gas);
    rejected.execute_blocks();
    BOOST_CHECK(!rejected.get_execution_status());
    BOOST_CHECK(!rejected.first_frame_gas);
    BOOST_CHECK(rejected.sender_balance() == 1000000);
    block_loader short_trace;
    short_trace.tx = short_gas.tx;
    zkevm_basic_input_generator trace(&short_trace);
    BOOST_REQUIRE(!trace.get_execution_status());
    BOOST_CHECK(std::ranges::none_of(trace.zkevm_states(), [](const auto &state) {
        return state.opcode() == opcode_to_number(zkevm_opcode::start_transaction);
    }));

    BOOST_CHECK_EQUAL(evmpp_intrinsic_gas(bytes(32, 0), true), 53000 + 32 * 4 + 2);
    BOOST_CHECK_EQUAL(evmpp_intrinsic_gas(bytes(33, 0), true), 53000 + 33 * 4 + 4);
    BOOST_CHECK_THROW(evmpp_intrinsic_gas({}, false, std::numeric_limits<std::size_t>::max()), std::overflow_error);
}

BOOST_AUTO_TEST_CASE(nil_gas_diagnostics_preserve_envelope_distinctions) {
    boost::property_tree::ptree fixture;
    boost::property_tree::read_json(std::string(TEST_DATA_DIR) + "nil_roots.json", fixture);
    const auto &cases = fixture.get_child("cases");
    const auto record = std::find_if(cases.begin(), cases.end(), [](const auto &row) {
        return row.second.template get<std::string>("name") == "one";
    });
    BOOST_REQUIRE(record != cases.end());
    const auto &block = record->second;
    auto header = decode(block.get<std::string>("block_data"));
    auto tx = decode(block.get_child("in_transactions.entries").front().second.data());
    auto receipt = decode(block.get_child("receipts.entries").front().second.data());
    using issue = nil_evmpp_entry_issue;
    BOOST_CHECK_THROW(inspect_nil_evmpp_entry(header, tx, receipt), std::invalid_argument);    // fixture has zero price
    header[540] = 100;
    auto report = inspect_nil_evmpp_entry(header, tx, receipt);
    BOOST_CHECK_EQUAL(report.gas_limit, 5000u);
    BOOST_CHECK_EQUAL(report.intrinsic_gas, 21052u);
    BOOST_CHECK_EQUAL(report.receipt_gas_used, 21000u);
    BOOST_CHECK(report.issues.contains(issue::insufficient_gas_limit));
    BOOST_CHECK(report.issues.contains(issue::incompatible_receipt_gas));
    BOOST_CHECK(report.issues.contains(issue::external_authorization_and_nonce));

    // FeeCredit = 100*(2^64 + 30000) + 99. The pinned node truncates the quotient to uint64.
    std::fill_n(tx.begin() + 1, 32, 0);
    const auto credit = 3000099u;
    for (unsigned i = 0; i < 4; ++i)
        tx[1 + i] = (credit >> (8 * i)) & 255;
    tx[9] = 100;
    receipt[5] = 0x3c;
    receipt[6] = 0x52;    // intrinsic = 21052
    report = inspect_nil_evmpp_entry(header, tx, receipt);
    BOOST_CHECK_EQUAL(report.gas_limit, 30000u);
    BOOST_CHECK(report.issues == std::set<issue> {issue::external_authorization_and_nonce});
    tx[0] = 1;
    report = inspect_nil_evmpp_entry(header, tx, receipt);
    BOOST_CHECK(report.issues == std::set<issue> {issue::internal_delivery});
    tx[0] = 2;
    BOOST_CHECK(inspect_nil_evmpp_entry(header, tx, receipt).issues.contains(issue::deployment_destination));
}
