#define BOOST_TEST_MODULE blueprint_nil_execution_block

#include <algorithm>
#include <boost/property_tree/json_parser.hpp>
#include <boost/test/unit_test.hpp>

#include <nil/blueprint/zkevm_bbf/types/mpt_policies.hpp>
#include <nil/crypto3/hash/poseidon.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_byte_policy.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/alt_bn128.hpp>
#include <nil/crypto3/hash/algorithm/hash.hpp>
#include <nil/blueprint/bbf/circuit_builder.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/nil_execution_block_json.hpp>
#include "circuit_test_fixture.hpp"

namespace {
    using hash_type = nil::crypto3::hashes::poseidon<nil::blueprint::bbf::nil_byte_policy>;
    using trie_policy = nil::blueprint::bbf::mpt::nil_state_trie_policy<hash_type>;
    using namespace nil::blueprint::bbf;
    using namespace nil::blueprint::bbf::zkevm_big_field;
    using field = hash_type::field_type;
    using builder = circuit_builder<field, nil_execution_block, nil_execution_block_shape>;
    using bytes = nil_execution_block_data::bytes;
    using layout = nil_block_data_roots<std::uint8_t>;

    struct fixture_block {
        std::uint32_t shard;
        bytes parent_hash, hash;
        nil_execution_block_data data;
        nil_execution_proposal proposal {};

        explicit fixture_block(const std::string &name) {
            boost::property_tree::ptree json;
            boost::property_tree::read_json(std::string(TEST_DATA_DIR) + "nil_execution_block/" + name + ".json", json);
            shard = json.get<std::uint32_t>("shard_id");
            parent_hash = nil_execution_json::hex(json.get<std::string>("parent_hash"));
            hash = nil_execution_json::hex(json.get<std::string>("block_hash"));
            data = nil_execution_json::witness(json);
            proposal = nil_execution_json::proposal(json);
        }

        bytes block_hash(const bytes &header) const {
            hash_type::digest_type digest = nil::crypto3::hash<hash_type>(header);
            digest[0] = shard >> 8;
            digest[1] = shard & 255;
            return {digest.begin(), digest.end()};
        }
        auto prepare() const {
            return prepare_nil_execution_block(data, proposal, parent_hash, hash, shard, 0.5);
        }
    };

    bool satisfied(const fixture_block &block) {
        auto [shape, input] = block.prepare();
        builder b(shape);
        auto [assignment, component, desc] = b.assign(input);
        return b.is_satisfied(assignment, {.thread_pool_size = 1});
    }
}    // namespace

BOOST_GLOBAL_FIXTURE(zkEVMGlobalFixture);
BOOST_FIXTURE_TEST_SUITE(block_execution, CircuitTestFixture)

BOOST_AUTO_TEST_CASE(whole_node_blocks) {
    for (const auto *name : {"forward_only_block", "empty_block", "refund_block", "multiple_refunds_block",
                             "new_recipient_refund_block", "zero_new_recipient_refund_block", "split_leaf_refund_block",
                             "split_extension_refund_block", "split_at_branch_refund_block"}) {
        BOOST_TEST_CONTEXT(name) {
            fixture_block block(name);
            auto [shape, input] = block.prepare();
            builder b(shape);
            auto [assignment, component, desc] = b.assign(input);
            BOOST_REQUIRE(b.is_satisfied(assignment, {.thread_pool_size = 1}));
            if (generate_proof) {
                auto statement =
                    nil_execution_block_public_inputs<field>(shape, block.parent_hash, block.hash, block.proposal);
                auto wrong_parent = statement, wrong_child = statement, wrong_proposal = statement;
                wrong_parent[0][31] += 1;
                wrong_child[0][63] += 1;
                if (shape.refund_accounts.empty()) {
                    wrong_proposal[0].back() += 1;
                } else {
                    using circuit = nil_execution_block<field, GenerationStage::assignment>;
                    const auto last_refund =
                        circuit::public_prefix_size + (shape.refund_accounts.size() - 1) * shape.refund_record.size();
                    wrong_proposal[0][last_refund + 133] += 1;    // refund value
                }
                BOOST_REQUIRE(check_proof<field>(
                    b.get_circuit(), assignment, desc,
                    {{statement, true}, {wrong_parent, false}, {wrong_child, false}, {wrong_proposal, false}}));
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(refund_requires_the_node_state_change_and_receipt) {
    fixture_block honest("refund_block");
    // Keep the block identity and receipt root internally consistent, so this
    // change tests refund execution rules independently of SSZ/MPT authentication.
    auto gas = honest;
    gas.data.receipts[0][5] = 1;
    const auto receipt_root = mpt::ordered_trie_root<trie_policy>(gas.data.receipts);
    std::copy(receipt_root.begin(), receipt_root.end(), gas.data.header.begin() + layout::receipts_offset);
    gas.hash = gas.block_hash(gas.data.header);
    BOOST_CHECK(!satisfied(gas));

    auto unchanged = honest;
    std::copy_n(unchanged.data.parent_header.begin() + layout::smart_contracts_offset, 32,
                unchanged.data.header.begin() + layout::smart_contracts_offset);
    unchanged.hash = unchanged.block_hash(unchanged.data.header);
    BOOST_CHECK(!satisfied(unchanged));

    auto wrong_opening = honest;
    wrong_opening.data.refund_account_proofs.front().back().back() ^= 1;
    BOOST_CHECK(!satisfied(wrong_opening));
    auto changed_proposal = honest;
    changed_proposal.proposal.inbound[0][133] ^= 1;
    BOOST_CHECK_THROW(changed_proposal.prepare(), std::invalid_argument);

    // Authenticate a different refund amount in *both* ordered tries and the
    // proposal, while retaining the genuine post-state for the original amount.
    auto amount = changed_proposal;
    amount.data.inbound = amount.proposal.inbound;
    hash_type::digest_type id = nil::crypto3::hash<hash_type>(amount.data.inbound[0]);
    std::copy_n(amount.data.inbound[0].begin() + nil_transaction_shape::to_offset, 2, id.begin());
    std::copy(id.begin(), id.end(), amount.data.receipts[0].begin() + nil_receipt_layout::txn_hash_offset);
    auto root = mpt::ordered_trie_root<trie_policy>(amount.data.inbound);
    std::copy(root.begin(), root.end(), amount.data.header.begin() + layout::in_transactions_offset);
    root = mpt::ordered_trie_root<trie_policy>(amount.data.receipts);
    std::copy(root.begin(), root.end(), amount.data.header.begin() + layout::receipts_offset);
    amount.hash = amount.block_hash(amount.data.header);
    BOOST_CHECK(!satisfied(amount));
}

BOOST_AUTO_TEST_CASE(refund_rejects_uint256_wraparound) {
    fixture_block block("refund_block");
    const auto path = block.prepare().first.refund_accounts.front();
    auto replace_balance = [&](auto &nodes, std::array<std::uint8_t, 32> value) {
        for (std::size_t i = nodes.size(); i-- > 0;) {
            const auto &node = path.nodes[i];
            const auto pos = node.payload_offset() + (node.type == nil_state_path::kind::leaf ? 21 : 0);
            std::copy(value.begin(), value.end(), nodes[i].begin() + pos);
            value = nil::crypto3::hash<hash_type>(nodes[i]);
        }
        return value;
    };
    std::array<std::uint8_t, 32> previous, wrapped {};
    previous.fill(255);
    // (2^256 - 1 + 731) mod 2^256 equals 730, little-endian 0x02da.
    wrapped[0] = 0xda;
    wrapped[1] = 2;
    auto before = replace_balance(block.data.refund_account_proofs.front(), previous);
    auto child_path = block.data.refund_account_proofs.front();
    auto after = replace_balance(child_path, wrapped);
    std::copy(before.begin(), before.end(), block.data.parent_header.begin() + layout::smart_contracts_offset);
    block.parent_hash = block.block_hash(block.data.parent_header);
    std::copy(block.parent_hash.begin(), block.parent_hash.end(), block.proposal.parent_hash.begin());
    std::copy(block.parent_hash.begin(), block.parent_hash.end(),
              block.data.header.begin() + layout::previous_block_offset);
    std::copy(after.begin(), after.end(), block.data.header.begin() + layout::smart_contracts_offset);
    block.hash = block.block_hash(block.data.header);
    BOOST_CHECK(!satisfied(block));
}

BOOST_AUTO_TEST_CASE(new_refunds_authenticate_absence_and_exact_created_account) {
    fixture_block honest("new_recipient_refund_block");
    auto shape = honest.prepare().first;
    const auto &path = shape.refund_accounts.front();
    BOOST_REQUIRE(shape.created_refunds.contains(0));
    BOOST_REQUIRE(path.nodes.size() >= 2);
    const auto branch_index = path.nodes.size() - 2;
    const auto &branch = path.nodes[branch_index];
    BOOST_REQUIRE(branch.type == nil_state_path::kind::branch);
    BOOST_REQUIRE(std::popcount(branch.children) >= 3);

    auto changed = [&](std::size_t node_index, std::size_t offset) {
        auto wrong = honest;
        auto &nodes = wrong.data.refund_account_proofs.front();
        nodes[node_index].at(offset) ^= 1;
        hash_type::digest_type digest = nil::crypto3::hash<hash_type>(nodes[node_index]);
        for (std::size_t i = node_index; i-- > 0;) {
            std::copy(digest.begin(), digest.end(), nodes[i].begin() + path.nodes[i].payload_offset());
            digest = nil::crypto3::hash<hash_type>(nodes[i]);
        }
        std::copy(digest.begin(), digest.end(), wrong.data.header.begin() + layout::smart_contracts_offset);
        wrong.hash = wrong.block_hash(wrong.data.header);
        return wrong;
    };

    const auto leaf = path.nodes.back().payload_offset();
    BOOST_CHECK(!satisfied(changed(path.nodes.size() - 1, leaf + nil_smart_contract_layout::code_hash_offset)));
    BOOST_CHECK(!satisfied(changed(path.nodes.size() - 1, leaf + 21)));
    const auto first_child = branch.header().size();
    const auto sibling = first_child == branch.payload_offset() ? first_child + 32 : first_child;
    BOOST_CHECK(!satisfied(changed(branch_index, sibling)));

    fixture_block zero("zero_new_recipient_refund_block");
    BOOST_REQUIRE_EQUAL(zero.prepare().first.refund_accounts.front().nodes.size(), 1);
    auto missing = zero;
    std::copy_n(missing.data.parent_header.begin() + layout::smart_contracts_offset, 32,
                missing.data.header.begin() + layout::smart_contracts_offset);
    missing.hash = missing.block_hash(missing.data.header);
    BOOST_CHECK(!satisfied(missing));
    auto wrong_mode = zero;
    wrong_mode.data.created_refunds.clear();
    BOOST_CHECK(!satisfied(wrong_mode));
}

BOOST_AUTO_TEST_CASE(split_refunds_preserve_the_old_compact_paths) {
    for (const auto &[name, expected] : std::vector<std::pair<std::string, nil_state_path::kind>> {
             {"split_leaf_refund_block", nil_state_path::kind::leaf},
             {"split_extension_refund_block", nil_state_path::kind::extension},
             {"split_at_branch_refund_block", nil_state_path::kind::branch}}) {
        fixture_block block(name);
        const auto shape = block.prepare().first;
        const auto &path = shape.refund_accounts.front();
        BOOST_REQUIRE(path.nodes.size() >= 2);
        BOOST_CHECK(shape.surviving_accounts.at(0).nodes.at(path.nodes.size() - 1).type == expected);
        auto missing = block;
        missing.data.surviving_account_proofs.clear();
        BOOST_CHECK_THROW(satisfied(missing), std::invalid_argument);
        auto wrong = block;
        wrong.data.surviving_account_proofs[0] = wrong.data.refund_account_proofs[0];
        BOOST_CHECK_THROW(satisfied(wrong), std::invalid_argument);
        // Give both openings the same correctly rehashed child trie, with one
        // unrelated account changed. Its reconstructed old root must still fail.
        auto changed = block;
        auto &surviving = changed.data.surviving_account_proofs.at(0);
        const auto &sibling_path = shape.surviving_accounts.at(0);
        surviving.back().back() ^= 1;
        std::array<std::uint8_t, 32> digest {};
        for (std::size_t i = surviving.size(); i-- > 0;) {
            digest = nil::crypto3::hash<hash_type>(surviving[i]);
            if (i <= path.nodes.size() - 2)
                changed.data.refund_account_proofs[0][i] = surviving[i];
            if (i)
                std::copy(digest.begin(), digest.end(),
                          surviving[i - 1].begin() + sibling_path.nodes[i - 1].payload_offset());
        }
        std::copy(digest.begin(), digest.end(), changed.data.header.begin() + layout::smart_contracts_offset);
        changed.hash = changed.block_hash(changed.data.header);
        BOOST_CHECK(!satisfied(changed));
    }
}

BOOST_AUTO_TEST_CASE(refunds_consume_each_intermediate_state_in_proposal_order) {
    fixture_block block("multiple_refunds_block");
    BOOST_REQUIRE_EQUAL(block.data.inbound.size(), 3);
    auto stale = block;
    // The first and last credits touch the same account. Its first opening is
    // valid under the parent but fails under the root obtained after credit #2.
    stale.data.refund_account_proofs[2] = stale.data.refund_account_proofs[0];
    BOOST_CHECK(!satisfied(stale));

    auto mixed = block;
    mixed.data.refund_account_proofs[1].back().back() ^= 1;
    BOOST_CHECK(!satisfied(mixed));

    auto missing = block;
    missing.data.refund_account_proofs.pop_back();
    BOOST_CHECK_THROW(missing.prepare(), std::invalid_argument);

    auto reordered = block;
    std::swap(reordered.proposal.inbound[0], reordered.proposal.inbound[2]);
    BOOST_CHECK_THROW(reordered.prepare(), std::invalid_argument);
    reordered.data.inbound = reordered.proposal.inbound;
    std::swap(reordered.data.receipts[0], reordered.data.receipts[2]);
    auto root = mpt::ordered_trie_root<trie_policy>(reordered.data.inbound);
    std::copy(root.begin(), root.end(), reordered.data.header.begin() + layout::in_transactions_offset);
    root = mpt::ordered_trie_root<trie_policy>(reordered.data.receipts);
    std::copy(root.begin(), root.end(), reordered.data.header.begin() + layout::receipts_offset);
    reordered.hash = reordered.block_hash(reordered.data.header);
    BOOST_CHECK(!satisfied(reordered));

    auto unsupported = block;
    fixture_block call("storage_block");
    unsupported.data.inbound[2] = call.data.inbound[0];
    unsupported.data.receipts[2] = call.data.receipts[0];
    BOOST_CHECK_EXCEPTION(unsupported.prepare(), nil_unverified_block_transaction,
                          [](const auto &error) { return error.index == 2; });
}

BOOST_AUTO_TEST_CASE(node_deliveries_must_agree_at_entry) {
    for (const auto *name :
         {"block", "out_of_gas_block", "failed_block", "outbound_block", "storage_block", "external_block"}) {
        BOOST_TEST_CONTEXT(name) {
            fixture_block block(name);
            BOOST_CHECK_THROW(block.prepare(), nil_unverified_block_transaction);
            BOOST_REQUIRE_EQUAL(block.data.inbound.size(), block.data.receipts.size());
            for (std::size_t i = 0; i < block.data.inbound.size(); ++i) {
                const auto report =
                    inspect_nil_evmpp_entry(block.data.header, block.data.inbound[i], block.data.receipts[i]);
                const auto entry_type = nil_transaction_shape::parse(block.data.inbound[i]).is_internal() ?
                                            nil_evmpp_entry_issue::internal_delivery :
                                            nil_evmpp_entry_issue::external_authorization_and_nonce;
                BOOST_CHECK(report.issues.contains(entry_type));
            }
        }
    }
    fixture_block ordinary("block");
    const auto entry =
        inspect_nil_evmpp_entry(ordinary.data.header, ordinary.data.inbound[0], ordinary.data.receipts[0]);
    BOOST_CHECK_EQUAL(entry.gas_limit, 30000u);
    BOOST_CHECK_GE(entry.gas_limit, entry.intrinsic_gas);
    BOOST_CHECK_EQUAL(entry.receipt_gas_used, 11u);
    BOOST_CHECK(entry.issues.contains(nil_evmpp_entry_issue::incompatible_receipt_gas));

    // Bypass the admission check by withholding an entire genuine body. The
    // trusted circuit still checks its roots against the same node-produced header.
    ordinary.data.inbound.clear();
    ordinary.data.receipts.clear();
    BOOST_CHECK_THROW(ordinary.prepare(), std::invalid_argument);
    ordinary.proposal.inbound.clear();
    BOOST_CHECK(!satisfied(ordinary));
}

BOOST_AUTO_TEST_CASE(authenticated_header_and_proposal) {
    fixture_block honest("empty_block");
    fixture_block dropped("dropped_external_block");
    BOOST_REQUIRE(dropped.hash == honest.hash && dropped.data.header == honest.data.header);
    BOOST_REQUIRE(dropped.data.inbound.empty() && dropped.proposal.inbound.size() == 1);
    BOOST_CHECK_THROW(dropped.prepare(), std::invalid_argument);
    BOOST_CHECK_THROW(nil_execution_block_public_inputs<field>(honest.prepare().first, honest.parent_hash, honest.hash,
                                                               dropped.proposal),
                      std::invalid_argument);
    for (auto offset : {layout::smart_contracts_offset, layout::in_transactions_offset, layout::receipts_offset,
                        layout::timestamp_offset, layout::gas_price_start}) {
        auto altered = honest;
        altered.data.header[offset] ^= 1;
        altered.hash = altered.block_hash(altered.data.header);
        BOOST_CHECK(!satisfied(altered));
    }
    auto different_parent = honest;
    different_parent.data.header[layout::previous_block_offset + 4] ^= 1;
    different_parent.hash = different_parent.block_hash(different_parent.data.header);
    BOOST_CHECK_THROW(different_parent.prepare(), std::invalid_argument);
    // Test the linkage gates even if a caller bypasses the native loader.
    auto [honest_shape, disconnected] = honest.prepare();
    disconnected.block.block_data.assign(different_parent.data.header.begin(), different_parent.data.header.end());
    std::copy(different_parent.hash.begin(), different_parent.hash.end(), disconnected.block_hash.begin());
    builder direct(honest_shape);
    auto [bad_link, ignored, info] = direct.assign(disconnected);
    BOOST_CHECK(!direct.is_satisfied(bad_link, {.thread_pool_size = 1}));

    auto altered = honest;
    altered.proposal.parent_hash[31] ^= 1;
    BOOST_CHECK_THROW(altered.prepare(), std::invalid_argument);
    altered = honest;
    ++altered.proposal.parent_height;
    BOOST_CHECK(!satisfied(altered));
    altered = honest;
    altered.proposal.main_chain_hash.front() ^= 1;
    BOOST_CHECK(!satisfied(altered));
    altered = honest;
    BOOST_REQUIRE_EQUAL(altered.proposal.shard_hashes.size(), 2u);
    std::swap(altered.proposal.shard_hashes[0], altered.proposal.shard_hashes[1]);
    BOOST_CHECK(!satisfied(altered));

    fixture_block forward("forward_only_block");
    BOOST_REQUIRE_GE(forward.proposal.forwarded.size(), 2u);
    const auto shape = forward.prepare().first;
    auto missing = forward.proposal;
    missing.forwarded.pop_back();
    BOOST_CHECK_THROW(nil_execution_block_public_inputs<field>(shape, forward.parent_hash, forward.hash, missing),
                      std::invalid_argument);
    std::swap(forward.proposal.forwarded[0], forward.proposal.forwarded[1]);
    BOOST_CHECK_THROW(forward.prepare(), std::invalid_argument);
    forward.data.outbound = forward.proposal.forwarded;
    BOOST_CHECK(!satisfied(forward));
}

BOOST_AUTO_TEST_CASE(regular_shard_gas_price_limits) {
    // Isolate the header transition using an empty Go-built block. Rehash both
    // endpoints after editing the parent price and advertised child price.
    for (auto [old_price, new_price] :
         {std::pair {0u, 100u}, {102u, 101u}, {999u, 998u}, {1000u, 999u}, {65536u, 999u}}) {
        fixture_block block("empty_block");
        auto &parent = block.data.parent_header;
        std::fill_n(parent.begin() + layout::receipts_offset - 8, 8, 0);
        std::fill_n(parent.begin() + layout::gas_price_start, 32, 0);
        for (std::size_t i = 0; i < 4; ++i)
            parent[layout::gas_price_start + i] = (old_price >> (8 * i)) & 255;
        block.parent_hash = block.block_hash(parent);
        std::copy(block.parent_hash.begin(), block.parent_hash.end(), block.proposal.parent_hash.begin());
        std::copy(block.parent_hash.begin(), block.parent_hash.end(),
                  block.data.header.begin() + layout::previous_block_offset);
        block.data.header[layout::gas_price_start] = new_price & 255;
        block.data.header[layout::gas_price_start + 1] = new_price >> 8;
        block.hash = block.block_hash(block.data.header);
        BOOST_CHECK(satisfied(block));
        block.data.header[layout::gas_price_start] ^= 1;
        block.hash = block.block_hash(block.data.header);
        BOOST_CHECK(!satisfied(block));
    }
}
BOOST_AUTO_TEST_SUITE_END()
