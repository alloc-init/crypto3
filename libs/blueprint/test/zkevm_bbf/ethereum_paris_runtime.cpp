#define BOOST_TEST_MODULE blueprint_ethereum_paris_runtime

#include <string>

#include <boost/algorithm/hex.hpp>
#include <boost/test/unit_test.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/ethereum_paris_runtime.hpp>

namespace {
    using namespace nil::blueprint::bbf::ethereum_paris_detail;
    using nil::blueprint::bbf::ethereum_rlp::bytes;
    using nil::blueprint::bbf::ethereum_rlp::integer;

    bytes hex(const std::string &text) {
        bytes out;
        boost::algorithm::unhex(text, std::back_inserter(out));
        return out;
    }

    // solc 0.8.20, optimizer runs 200, evmVersion paris, no CBOR metadata.
    // contract Constant { function answer() external pure returns (uint256) { return 42; }
    //                     function fail() external pure { revert(); } }
    const std::string solc_runtime =
        "6080604052348015600f57600080fd5b506004361060325760003560e01c806385bb7d691460375780"
        "63a9cc471814604b575b600080fd5b602a60405190815260200160405180910390f35b6052600080fd5b00";
    const std::string solc_constructor = "6080604052348015600f57600080fd5b5060548061001e6000396000f3fe";

    template<typename Result>
    void check_halt(const Result &result, bool success, bool reverted, std::uint64_t used) {
        BOOST_CHECK_EQUAL(result.success, success);
        BOOST_CHECK_EQUAL(result.reverted, reverted);
        BOOST_CHECK_EQUAL(result.gas, used);
    }
}    // namespace

BOOST_AUTO_TEST_CASE(solidity_dispatch_and_creation_match_paris_vm) {
    // Gas/status and deployed bytes from py-evm ParisVM, excluding intrinsic transaction gas.
    const auto code = hex(solc_runtime);
    const auto init = hex(solc_constructor + solc_runtime);
    check_halt(paris_runtime(code, hex("85bb7d69"), 146, 0), true, false, 146);
    check_halt(paris_runtime(code, hex("85bb7d69"), 145, 0), false, false, 145);
    check_halt(paris_runtime(code, hex("a9cc4718"), 129, 0), false, true, 129);
    check_halt(paris_runtime(code, hex("a9cc4719"), 100000, 0), false, true, 126);
    check_halt(paris_runtime(code, {}, 100000, 0), false, true, 70);
    check_halt(paris_runtime(code, hex("85bb7d69"), 100000, 13), false, true, 45);

    const auto created = paris_runtime_create(init, 16869, 0, false);
    check_halt(created, true, false, 16869);
    BOOST_CHECK(created.runtime == code);
    const auto unfunded_deposit = paris_runtime_create(init, 16868, 0, false);
    check_halt(unfunded_deposit, false, false, 16868);
    BOOST_CHECK(unfunded_deposit.runtime.empty());
    const auto reverted = paris_runtime_create(init, 45, 13, false);
    check_halt(reverted, false, true, 45);
    BOOST_CHECK(reverted.runtime.empty());
    check_halt(paris_runtime_create(init, 44, 13, false), false, false, 44);
}

BOOST_AUTO_TEST_CASE(creation_rules_and_profile_limits) {
    auto limit = paris_runtime_create(hex("6160006000f3"), 6000000, 0, false);
    check_halt(limit, true, false, 4918662);
    BOOST_CHECK(limit.runtime == bytes(24576, 0));
    check_halt(paris_runtime_create(hex("6160016000f3"), 6000000, 0, false), false, false, 6000000);
    check_halt(paris_runtime_create(hex("60ef60005360016000f3"), 10000, 0, false), false, false, 10000);
    check_halt(paris_runtime_create(hex("60016000f3"), 209, 0, false), true, false, 209);
    check_halt(paris_runtime_create(hex("60016000f3"), 208, 0, false), false, false, 208);
    check_halt(paris_runtime_create(hex("60006000fd"), 6, 0, false), false, true, 6);
    check_halt(paris_runtime_create(hex("fe"), 6, 0, false), false, false, 6);
    check_halt(paris_runtime_create(bytes(49153, 0), 0, 0, false), true, false, 0);
    bytes large(128 * 1024 + 1, 0x55);
    BOOST_CHECK_THROW(paris_runtime_create(large, 100000, 0, false), std::length_error);
    check_halt(paris_runtime_create(large, 100000, 0, true), false, false, 100000);
    check_halt(paris_runtime_create(hex("55"), 100000, 0, false), false, false, 100000);
    BOOST_CHECK_THROW(paris_runtime_create(hex("6001600055"), 100000, 0, false), std::invalid_argument);
    BOOST_CHECK_THROW(paris_runtime(hex("f1"), {}, 100000, 0), std::invalid_argument);
    BOOST_CHECK_THROW(paris_runtime(hex("5b600056"), {}, 5000000, 0), std::length_error);
}

BOOST_AUTO_TEST_CASE(top_level_environment_and_log_words) {
    using namespace nil::blueprint::bbf;
    ethereum_keccak_claims claims;
    ethereum_authenticated_trie trie(mpt::ethereum_state_trie_policy<> {}.empty_root(), {}, claims);
    paris_storage journal(trie);
    ethereum_paris_transfer tx {};
    tx.sender.back() = 0x11;
    tx.recipient.back() = 0x22;
    tx.effective_gas_price = 1234567;
    header block {};
    block.beneficiary.back() = 0x33;
    block.timestamp = 1670000012;
    block.number = 16000001;
    block.prev_randao[0] = 0xf1;
    block.gas_limit = 30000000;
    block.base_fee = 1200000;
    std::vector<ethereum_receipt_log> logs;
    paris_runtime_context context {tx, block, 1, 999, journal, logs};
    // Materialize each environmental opcode as a constructor's returned word.
    const std::pair<std::uint8_t, integer> fields[] = {
        {0x30, 0x22},     {0x32, 0x11},       {0x33, 0x11},     {0x3a, 1234567},
        {0x41, 0x33},     {0x42, 1670000012}, {0x43, 16000001}, {0x44, integer(0xf1) << 248},
        {0x45, 30000000}, {0x46, 1},          {0x47, 999},      {0x48, 1200000}};
    for (const auto &[opcode, expected] : fields) {
        auto code = hex("60005260206000f3");
        code.insert(code.begin(), opcode);
        const auto result = paris_runtime_create(code, 7000, 0, false, &context);
        check_halt(result, true, false, opcode == 0x47 ? 6420 : 6417);
        BOOST_CHECK(ethereum_rlp::from_big_endian(result.runtime) == expected);
    }

    // Write 0xab at byte 31. Hash across the page boundary and emit LOG2.
    const auto code = hex("60ab601f5360126002601f206002601fa2");
    const auto gas = 7 * 3 + 3 + 6 + 30 + 6 + 3 * 375 + 2 * 8;
    check_halt(paris_runtime(code, {}, gas - 1, 0, &context), false, false, gas - 1);
    BOOST_REQUIRE(logs.empty());
    check_halt(paris_runtime(code, {}, gas, 0, &context), true, false, gas);
    BOOST_REQUIRE_EQUAL(logs.size(), 1);
    BOOST_CHECK(logs[0].address == tx.recipient);
    BOOST_CHECK(logs[0].data == bytes({0xab, 0}));
    BOOST_REQUIRE_EQUAL(logs[0].topics.size(), 2);
    const mpt::digest topic = nil::crypto3::hash<ethereum_keccak>(logs[0].data);
    BOOST_CHECK(logs[0].topics[0] == topic);
    BOOST_CHECK(ethereum_rlp::from_big_endian(logs[0].topics[1]) == 0x12);
    context.balance = integer(1) << 256;
    BOOST_CHECK_THROW(paris_runtime(hex("4760006000a1"), {}, 1000, 0, &context), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(empty_return_buffer_and_hash_gas_boundaries) {
    check_halt(paris_runtime(hex("6000600060ff3e"), {}, 12, 0), true, false, 12);
    check_halt(paris_runtime(hex("6000600160003e"), {}, 100, 0), false, false, 100);
    check_halt(paris_runtime(hex("6001600060003e"), {}, 100, 0), false, false, 100);
    check_halt(paris_runtime(hex("60007f" + std::string(64, 'f') + "20"), {}, 36, 0), true, false, 36);
    check_halt(paris_runtime(hex("6021600020"), {}, 54, 0), true, false, 54);
    check_halt(paris_runtime(hex("6021600020"), {}, 53, 0), false, false, 53);
    BOOST_CHECK_THROW(paris_runtime(hex("62400001600020"), {}, 1000000000, 0), std::length_error);
}

BOOST_AUTO_TEST_CASE(undefined_paris_bytes_and_unsupported_instructions) {
    for (const auto *op : {"0c", "1e", "21", "49", "5c", "5d", "5e", "5f", "a5", "ef", "f6", "fe"})
        check_halt(paris_runtime(hex(op), {}, 1000, 0), false, false, 1000);
    for (const auto *op : {"f0", "f1", "f2", "f4", "f5", "fa", "ff"})
        BOOST_CHECK_THROW(paris_runtime(hex(op), {}, 1000, 0), std::invalid_argument);
    for (const auto *code : {"600131", "60013b", "60006000600060013c", "60013f", "600140"})
        BOOST_CHECK_THROW(paris_runtime(hex(code), {}, 10000, 0), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(jumps_stack_memory_and_arithmetic) {
    check_halt(paris_runtime(hex("6aff"), {}, 8, 0), true, false, 3);             // Truncated PUSH.
    check_halt(paris_runtime(hex("605b600156"), {}, 70, 0), false, false, 70);    // Immediate 0x5b.
    check_halt(paris_runtime(hex("600060ff5700"), {}, 70, 0), true, false, 16);
    check_halt(paris_runtime(hex("5f"), {}, 70, 0), false, false, 70);
    check_halt(paris_runtime(hex("01"), {}, 70, 0), false, false, 70);
    bytes overflow(1025, 0x58);
    check_halt(paris_runtime(overflow, {}, 5000, 0), false, false, 5000);
    check_halt(paris_runtime(hex("60806102c0525900"), {}, 100, 0), true, false, 81);
    check_halt(paris_runtime(hex("60806101005260ff610100535900"), {}, 100, 0), true, false, 47);

    // Empty constructor calldata reads zero. Copying beyond the source clears
    // previously written memory, including across page boundaries.
    for (const auto *copy : {"37", "39"}) {
        const auto init = hex(std::string("60ab602053602260ff6000") + copy + "60236000f3");
        const auto result = paris_runtime_create(init, 10000, 0, false);
        check_halt(result, true, false, 7039);
        BOOST_CHECK(result.runtime == bytes(35, 0));
    }
    const std::string max_word(64, 'f');
    check_halt(paris_runtime(hex("60007f" + max_word + "7f" + max_word + "3700"), {}, 12, 0), true, false, 12);
    check_halt(paris_runtime(hex("60017f" + max_word + "f3"), {}, 100, 0), false, false, 100);
    // Expanding to a virtual 1 TiB costs quadratic gas but requires no physical allocation.
    const std::uint64_t words = (std::uint64_t(1) << 35) + 1;
    const auto fee = static_cast<std::uint64_t>(3 * integer(words) + integer(words) * words / 512) + 6;
    check_halt(paris_runtime(hex("600165010000000000f3"), {}, fee, 0), true, false, fee);
    check_halt(paris_runtime(hex("600165010000000000f3"), {}, fee - 1, 0), false, false, fee - 1);

    // Materialize the calculation as deployed code to check its exact 256-bit result.
    const auto signed_div = paris_runtime_create(hex("600260036000030560005260206000f3"), 90000, 0, false);
    bytes negative_one(32, 0xff);
    BOOST_CHECK(signed_div.runtime == negative_one);
    const auto modular = paris_runtime_create(hex("600760027f" + max_word + "0960005260206000f3"), 10000, 0, false);
    bytes modular_expected(32, 0);
    modular_expected.back() = 2 * static_cast<unsigned>(((integer(1) << 256) - 1) % 7) % 7;
    BOOST_CHECK(modular.runtime == modular_expected);
}

BOOST_AUTO_TEST_CASE(public_calldata_copy_checks_padding_and_materialization_capacity) {
    // Copy bytes 1..3 from calldata over an existing 0xff byte and compare MLOAD
    // to the expected padded big-endian word. A mismatch enters INVALID.
    const auto code =
        hex("60ff600353600360016000376000517f010200ff00000000000000000000000000000000000000000000000000000000"
            "14603557fe5b00");
    auto result = paris_runtime(code, hex("000102"), 500, 0);
    BOOST_CHECK(result.success);
    // Four MiB bounds source bytes copied during this public computation.
    const bytes data(4 * 1024 * 1024 + 1, 0);
    BOOST_CHECK_THROW(paris_runtime(hex("624000016000600037"), data, 1000000000, 0), std::length_error);
}
