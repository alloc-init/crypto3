#define BOOST_TEST_MODULE blueprint_ethereum_l1_block

#include <fstream>
#include <boost/test/unit_test.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/alt_bn128.hpp>
#include <nil/blueprint/bbf/circuit_builder.hpp>
#include <nil/blueprint/zkevm_bbf/ethereum_l1_proof.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/ethereum_l1_json.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/ethereum_paris_create.hpp>

namespace {
    using namespace nil::blueprint::bbf;
    using field = nil::crypto3::algebra::fields::alt_bn128_scalar_field<254>;
    using circuit = zkevm_big_field::ethereum_l1_transfer<field, GenerationStage::assignment>;
    using builder = circuit_builder<field, zkevm_big_field::ethereum_l1_transfer>;
    using integer = boost::multiprecision::cpp_int;

    circuit::word as_word(integer x) {
        circuit::word limbs;
        for (auto &limb : limbs) {
            limb = static_cast<std::uint64_t>(x & UINT64_MAX);
            x >>= 64;
        }
        return limbs;
    }
}    // namespace

BOOST_AUTO_TEST_CASE(paris_literal_creation_gas_and_codecopy_boundaries) {
    using ethereum_paris_detail::paris_create;
    using ethereum_rlp::bytes;
    // At offset 9 the returned code starts with RETURN, followed by two
    // literal bytes and 30 zero bytes from beyond the end of initcode.
    bytes init {0x3d, 0x60, 33, 0x80, 0x60, 9, 0x3d, 0x39, 0x81, 0xf3, 0xab, 0xcd};
    constexpr std::uint64_t required = 19 + 12 + 33 * 200;
    bytes expected(33, 0);
    expected[0] = 0xf3;
    expected[1] = 0xab;
    expected[2] = 0xcd;
    auto exact = paris_create(init, required, false);
    BOOST_REQUIRE(exact.success);
    BOOST_CHECK_EQUAL(exact.gas, required);
    BOOST_CHECK(exact.runtime == expected);
    auto short_gas = paris_create(init, required - 1, false);
    BOOST_CHECK(!short_gas.success);
    BOOST_CHECK_EQUAL(short_gas.gas, required - 1);
    BOOST_CHECK(short_gas.runtime.empty());
    init[2] = 0;
    init[5] = 255;
    BOOST_CHECK(paris_create(init, 19, false).success);
    BOOST_CHECK(!paris_create(init, 18, false).success);
    init[0] = 0x00;
    BOOST_CHECK(paris_create(init, 0, false).success);
    auto collision = paris_create(init, 42, true);
    BOOST_CHECK(!collision.success);
    BOOST_CHECK_EQUAL(collision.gas, 42);
    init[0] = 0x60;
    BOOST_CHECK_THROW(paris_create(init, required, false), std::invalid_argument);
    auto collision_before_init = paris_create(init, required, true);
    BOOST_CHECK(!collision_before_init.success);
    BOOST_CHECK_EQUAL(collision_before_init.gas, required);
}

BOOST_AUTO_TEST_CASE(transfer_settlement_integer_boundaries) {
    circuit::input_type in;
    in.gas_limit = 22000;
    in.tx_nonce = in.sender_nonce_before = UINT64_MAX - 1;
    in.sender_nonce_after = UINT64_MAX;
    const integer base = integer(1) << 73, price = base + 3, cap = price + 200;
    const integer value = (integer(1) << 177) + 99;
    const integer balance = value + 22000 * cap;
    in.value = as_word(value);
    in.base_fee = as_word(base);
    in.effective_gas_price = as_word(price);
    in.max_fee_per_gas = as_word(cap);
    in.before = {as_word(balance), as_word(97), as_word(101)};
    in.after = {as_word(balance - value - 21000 * price), as_word(97 + value), as_word(101 + 63000)};
    builder b;
    auto valid = [&](auto data) {
        auto [assignment, component, desc] = b.assign(data);
        return b.is_satisfied(assignment, {.thread_pool_size = 1});
    };
    BOOST_REQUIRE(valid(in));
    auto wrong = in;
    wrong.after[2][0] += 1;
    BOOST_CHECK(!valid(wrong));
    wrong = in;
    wrong.max_fee_per_gas[0] += 1;
    BOOST_CHECK(!valid(wrong));    // Can pay the final fee, cannot reserve the signed fee cap.
    wrong = in;
    wrong.tx_nonce = wrong.sender_nonce_before = UINT64_MAX;
    wrong.sender_nonce_after = 0;
    BOOST_CHECK(!valid(wrong));
    wrong = in;
    wrong.gas_limit = 20999;
    BOOST_CHECK(!valid(wrong));
    wrong = in;
    wrong.after[1][2] += 1;
    BOOST_CHECK(!valid(wrong));
}

BOOST_AUTO_TEST_CASE(complete_public_block_and_rehashed_state_rejection) {
    using namespace ethereum_rlp;
    const auto parent = ethereum_block_identity("e5a54fe24ddad72a6e68c945119a1cd6e078854caf04f98c1f6089b881b78e2c");
    const auto child = ethereum_block_identity("ef6776d2c9d1ab25b38248efc162fa5e1e48ff7c13a0f88eb9f23c83a6b04ca8");
    std::ifstream file(std::string(TEST_DATA_DIR) + "ethereum_l1_transfer/block.json");
    auto data = read_ethereum_l1_block(file);
    auto in = authenticate_ethereum_l1_block(data, parent, child, 1);
    builder b;
    auto valid = [&](auto statement) {
        auto [assignment, component, desc] = b.assign(statement);
        return b.is_satisfied(assignment, {.thread_pool_size = 1});
    };
    BOOST_REQUIRE(valid(in));
    BOOST_CHECK_THROW(authenticate_ethereum_l1_block(data, parent, child, 2), std::invalid_argument);
    auto wrong = data;
    wrong.receipt.back() ^= 1;
    BOOST_CHECK_THROW(authenticate_ethereum_l1_block(wrong, parent, child, 1), std::invalid_argument);
    auto fields = [](view encoded) {
        std::vector<bytes> children;
        for (auto item : split_list(encoded))
            children.emplace_back(item.begin(), item.end());
        return children;
    };
    auto body = fields(data.block);
    auto transactions = fields(body[1]);
    transactions.push_back(transactions.front());
    body[1] = encode_list(transactions);
    wrong = data;
    wrong.block = encode_list(body);
    BOOST_CHECK_THROW(authenticate_ethereum_l1_block(wrong, parent, child, 1), std::invalid_argument);

    // Rebuild every affected trie reference and the child header after giving the
    // beneficiary one extra wei. All public hashes and paths are now consistent.
    auto &path = data.after[2];
    BOOST_REQUIRE_EQUAL(path.size(), 2u);
    const mpt::ethereum_state_trie_policy<> policy;
    const auto old_leaf_ref = encode_bytes(policy.hash(path.back()));
    auto leaf = fields(path.back());
    auto account = fields(string_value(leaf[1]));
    account[1] = encode_uint(uint_value(account[1]) + 1);
    leaf[1] = encode_bytes(encode_list(account));
    path.back() = encode_list(leaf);
    auto branch = fields(path.front());
    const auto it = std::find(branch.begin(), branch.end(), old_leaf_ref);
    BOOST_REQUIRE(it != branch.end());
    *it = encode_bytes(policy.hash(path.back()));
    auto new_root_node = encode_list(branch);
    for (auto &proof : data.after)
        proof.front() = new_root_node;
    body = fields(data.block);
    auto header = fields(body[0]);
    header[3] = encode_bytes(policy.hash(new_root_node));
    body[0] = encode_list(header);
    data.block = encode_list(body);
    const mpt::digest forged_hash = nil::crypto3::hash<ethereum_keccak>(body[0]);
    auto forged = authenticate_ethereum_l1_block(data, parent, forged_hash, 1);
    BOOST_CHECK(!valid(forged));
}

BOOST_AUTO_TEST_CASE(serialized_proof_commits_to_the_expected_block) {
    using namespace ethereum_rlp;
    const auto parent = ethereum_block_identity("e5a54fe24ddad72a6e68c945119a1cd6e078854caf04f98c1f6089b881b78e2c");
    const auto child = ethereum_block_identity("ef6776d2c9d1ab25b38248efc162fa5e1e48ff7c13a0f88eb9f23c83a6b04ca8");
    std::ifstream file(std::string(TEST_DATA_DIR) + "ethereum_l1_transfer/block.json");
    auto data = read_ethereum_l1_block(file);
    auto proof = prove_ethereum_l1_block(data, parent, child, 1);
    BOOST_REQUIRE(verify_ethereum_l1_block(data, parent, child, 1, proof));
    BOOST_CHECK(!verify_ethereum_l1_block(data, parent, child, 1, {}));
    BOOST_CHECK(!verify_ethereum_l1_block(data, parent, child, 1, view(proof).first(proof.size() / 2)));

    // A second, valid execution payload can have identical accounts, fees, nonce
    // and transfer. Its different hash must invalidate the original proof.
    const auto header = split_list(data.block).front();
    const auto randao = string_value(split_list(header)[13]);
    const auto position = static_cast<std::size_t>(randao.data() - data.block.data());
    data.block[position] ^= 1;
    const mpt::digest other_child = nil::crypto3::hash<ethereum_keccak>(header.begin(), header.end());
    BOOST_REQUIRE_NO_THROW(authenticate_ethereum_l1_block(data, parent, other_child, 1));
    BOOST_CHECK(!verify_ethereum_l1_block(data, parent, other_child, 1, proof));
    data.block[position] ^= 1;
    proof.push_back(0);
    BOOST_CHECK(!verify_ethereum_l1_block(data, parent, child, 1, proof));
    proof.pop_back();
    proof[1] ^= 1;    // Change a commitment digest without changing any wire lengths.
    BOOST_CHECK(!verify_ethereum_l1_block(data, parent, child, 1, proof));
}

BOOST_AUTO_TEST_CASE(erc20_approval_authentication_and_metered_settlement) {
    using namespace ethereum_rlp;
    const auto parent = ethereum_block_identity("d6a87cc498b4e664d4405e402ea8fc47f08dca643c9a1a7203281688728255d3");
    const auto child = ethereum_block_identity("293ef33062b33d4cee85734059c883d35e1c06e2a05de63720bbf967fb987edf");
    std::ifstream file(std::string(TEST_DATA_DIR) + "ethereum_l1_storage/mainnet.json");
    auto data = read_ethereum_l1_block(file);
    const auto state =
        authenticate_ethereum_l1_block_state(data, parent, child, 1, ethereum_paris_profile::erc20_approve);
    BOOST_REQUIRE_EQUAL(state.tx.gas_used, 46568u);
    BOOST_REQUIRE_EQUAL(state.tx.calldata.size(), 68u);
    BOOST_CHECK(state.accounts[1].before.storage_root != state.accounts[1].after.storage_root);
    BOOST_CHECK_THROW(authenticate_ethereum_l1_block(data, parent, child, 1), std::invalid_argument);

    auto in = authenticate_ethereum_l1_call_settlement(data, parent, child, 1);
    ethereum_l1_proof_detail::call_builder b;
    auto valid = [&](auto statement) {
        auto [assignment, component, desc] = b.assign(statement);
        return b.is_satisfied(assignment, {.thread_pool_size = 1});
    };
    BOOST_REQUIRE(valid(in));
    auto wrong = in;
    wrong.gas_used -= 1;
    BOOST_CHECK(!valid(wrong));
    wrong = in;
    wrong.gas_limit = 46567;
    BOOST_CHECK(!valid(wrong));
    wrong = in;
    wrong.after[2][0] += 1;
    BOOST_CHECK(!valid(wrong));

    auto tampered = data;
    tampered.code.front() ^= 1;
    BOOST_CHECK_THROW(authenticate_ethereum_l1_call_settlement(tampered, parent, child, 1), std::invalid_argument);
    // Rehash the singleton receipt trie and header after changing the event amount.
    // Header and trie are internally consistent, but the log contradicts signed calldata.
    tampered = data;
    tampered.receipt.back() ^= 1;
    auto body_fields = split_list(tampered.block);
    auto header_fields = split_list(body_fields.front());
    std::vector<bytes> header;
    for (auto f : header_fields)
        header.emplace_back(f.begin(), f.end());
    header[5] = encode_bytes(ethereum_paris_detail::singleton_trie_root(tampered.receipt));
    const auto new_header = encode_list(header);
    tampered.block = encode_list({new_header, bytes(body_fields[1].begin(), body_fields[1].end()), encode_list({})});
    const mpt::digest new_hash = nil::crypto3::hash<ethereum_keccak>(new_header);
    BOOST_CHECK_THROW(authenticate_ethereum_l1_call_settlement(tampered, parent, new_hash, 1), std::invalid_argument);
}
