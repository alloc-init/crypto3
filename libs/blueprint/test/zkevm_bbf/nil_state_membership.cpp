#define BOOST_TEST_MODULE blueprint_zkevm_bbf_nil_state_membership

#include <algorithm>
#include <array>
#include <cstdlib>
#include <span>
#include <string>
#include <vector>

#include <boost/algorithm/hex.hpp>
#include <boost/property_tree/json_parser.hpp>
#include <boost/test/unit_test.hpp>

#include <nil/crypto3/hash/poseidon.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_byte_policy.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/alt_bn128.hpp>
#include <nil/crypto3/hash/algorithm/hash.hpp>
#include <nil/blueprint/bbf/circuit_builder.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/circuits/nil_state_membership.hpp>
#include <nil/blueprint/zkevm_bbf/types/mpt_policies.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_account_code.hpp>
#include "circuit_test_fixture.hpp"

namespace {
    using hash_type = nil::crypto3::hashes::poseidon<nil::blueprint::bbf::nil_byte_policy>;
    using namespace nil::blueprint::bbf;
    using field = hash_type::field_type;
    using circuit = zkevm_big_field::nil_state_membership<field, GenerationStage::assignment>;
    using builder = circuit_builder<field, zkevm_big_field::nil_state_membership, nil_state_membership_shape>;
    using bytes = std::vector<std::uint8_t>;

    bytes decode(const std::string &text) {
        bytes out;
        boost::algorithm::unhex(text, std::back_inserter(out));
        return out;
    }

    template<typename Container>
    void fill(Container &out, const bytes &data) {
        if (out.size() != data.size()) {
            throw std::invalid_argument("Invalid fixture field length");
        }
        std::copy(data.begin(), data.end(), out.begin());
    }

    nil_state_path::proof_bytes proof_nodes(const boost::property_tree::ptree &entries) {
        nil_state_path::proof_bytes nodes;
        for (const auto &item: entries) {
            nodes.push_back(decode(item.second.data()));
        }
        return nodes;
    }

    circuit::proof_type witness(const nil_state_path::proof_bytes &nodes) {
        circuit::proof_type result;
        for (const auto &node: nodes) {
            result.emplace_back(node.begin(), node.end());
        }
        return result;
    }

    bool check_record(const boost::property_tree::ptree &record, bool mutations, bool prove,
                      const proof_public_input<field> *verifier_inputs = nullptr) {
        circuit::input_type input{};
        nil_state_membership_shape shape;
        const auto header = decode(record.get<std::string>("block_data"));
        input.block_data.assign(header.begin(), header.end());
        const auto address = decode(record.get<std::string>("address"));
        fill(input.address, address);
        std::array<std::uint8_t, 32> account_key{};
        std::copy(address.begin(), address.end(), account_key.begin() + 12);
        if (record.get<bool>("account_present")) {
            fill(input.account, decode(record.get<std::string>("account_value")));
        }
        auto account_nodes = proof_nodes(record.get_child("account_proof"));
        shape.account = nil_state_path::parse(account_nodes, account_key, input.account.size());
        input.account_proof = witness(account_nodes);
        if (const auto storage = record.get_optional<bool>("storage_present")) {
            std::array<std::uint8_t, 32> key;
            fill(key, decode(record.get<std::string>("storage_key")));
            std::copy(key.begin(), key.end(), input.slot.begin());
            if (*storage) {
                fill(input.value, decode(record.get<std::string>("storage_value")));
            }
            const auto nodes = proof_nodes(record.get_child("storage_proof"));
            shape.storage = nil_state_path::parse(nodes, key, input.value.size());
            input.storage_proof = witness(nodes);
        }

        builder b(shape);
        auto [assignment, component, desc] = b.assign(input);
        if (!b.is_satisfied(assignment, {.thread_pool_size = 1})) {
            return false;
        }
        if (prove || verifier_inputs) {
            proof_public_input<field> statement{input.block_data};
            auto append = [&](const auto &data) { statement[0].insert(statement[0].end(), data.begin(), data.end()); };
            append(input.address);
            append(input.account);
            if (shape.storage) {
                append(input.slot);
                append(input.value);
            }
            if (verifier_inputs)
                BOOST_REQUIRE(statement == *verifier_inputs);
            if (prove) {
                const auto &expected = verifier_inputs ? *verifier_inputs : statement;
                auto other = expected;
                other[0].back() += 1;
                BOOST_REQUIRE(
                    check_proof<field>(b.get_circuit(), assignment, desc, {{expected, true}, {other, false}}));
            }
        }
        if (mutations) {
            for (auto pos: {
                     circuit::state_root_offset, circuit::layout::encoded_size,
                     circuit::layout::encoded_size + 20 + circuit::storage_root_offset,
                     circuit::statement_size(shape) - 1
                 }) {
                assignment.public_input(0, pos) += 1;
                BOOST_CHECK(!b.is_satisfied(assignment, {.thread_pool_size = 1}));
                assignment.public_input(0, pos) -= 1;
            }
            // Recompute the public root after changing an SSZ byte. The only
            // remaining reason for rejection is the path/encoding constraint.
            auto reject_rerooted = [&](nil_state_path::proof_bytes nodes, std::size_t changed_node,
                                       circuit::input_type changed) {
                std::array<std::uint8_t, 32> digest{};
                for (std::size_t i = changed_node + 1; i-- > 0;) {
                    digest = nil::crypto3::hash<hash_type>(nodes[i]);
                    if (i > 0) {
                        auto &parent = nodes[i - 1];
                        std::copy(digest.begin(), digest.end(),
                                  parent.begin() + shape.account.nodes[i - 1].payload_offset());
                    }
                }
                std::copy(digest.begin(), digest.end(), changed.block_data.begin() + circuit::state_root_offset);
                changed.account_proof = witness(nodes);
                auto [bad, ignored, info] = b.assign(changed);
                BOOST_CHECK(!b.is_satisfied(bad, {.thread_pool_size = 1}));
            };
            auto bad_header = account_nodes;
            bad_header.front()[1] ^= 1;
            reject_rerooted(bad_header, 0, input);
            std::size_t depth = 0;
            for (std::size_t i = 0; i < shape.account.nodes.size(); ++i) {
                const auto &step = shape.account.nodes[i];
                if (step.type == nil_state_path::kind::branch) {
                    // Put a different address in the selected leaf but leave that leaf in the old branch slot.
                    BOOST_REQUIRE(depth >= 24);
                    const auto byte_index = depth / 2 - 12;
                    const auto alternate = std::uint8_t(address[byte_index] ^ (depth % 2 == 0 ? 16 : 1));
                    auto changed = input;
                    changed.address[byte_index] = changed.account[byte_index] = alternate;
                    auto nodes = account_nodes;
                    nodes.back()[shape.account.nodes.back().payload_offset() + byte_index] = alternate;
                    reject_rerooted(nodes, nodes.size() - 1, changed);
                    ++depth;
                } else {
                    if (step.nibbles != 0) {
                        auto nodes = account_nodes;
                        nodes[i][step.nibbles % 2 ? 14 : 15] ^= 1;
                        reject_rerooted(nodes, i, input);
                    }
                    depth += step.nibbles;
                }
            }
        }
        return true;
    }
} // namespace

BOOST_GLOBAL_FIXTURE(zkEVMGlobalFixture);

BOOST_FIXTURE_TEST_SUITE(nil_state, CircuitTestFixture)

BOOST_AUTO_TEST_CASE (go_authenticated_trie_openings) {
    boost::property_tree::ptree fixture;
    boost::property_tree::read_json(std::string(TEST_DATA_DIR) + "nil_state_proofs.json", fixture);
    auto check = [](const boost::property_tree::ptree &record) {
        auto open = [&](const bytes &parent, std::size_t offset, const char *key_field, const std::string &prefix) {
            mpt::digest root;
            BOOST_REQUIRE_GE(parent.size(), offset + root.size());
            std::copy_n(parent.begin() + offset, root.size(), root.begin());
            const auto nodes = proof_nodes(record.get_child(prefix + "_proof"));
            const mpt::nil_authenticated_trie<hash_type> trie(root, nodes);
            nil_state_path::proof_bytes visited;
            auto value = trie.get(decode(record.get<std::string>(key_field)), &visited);
            BOOST_CHECK(visited == nodes);
            BOOST_CHECK_EQUAL(!value.empty(), record.get<bool>(prefix + "_present"));
            BOOST_CHECK(value == decode(record.get<std::string>(prefix + "_value")));
            return value;
        };
        // Anchor the second opening in the account returned by the first, including absent slots.
        const auto header = decode(record.get<std::string>("block_data"));
        const auto account =
                open(header, nil_block_data_roots<std::uint8_t>::smart_contracts_offset, "address", "account");
        if (record.get_optional<bool>("storage_present"))
            open(account, nil_smart_contract_layout::storage_root_offset, "storage_key", "storage");
    };
    for (const auto &item: fixture.get_child("cases")) {
        BOOST_TEST_CONTEXT(item.second.get<std::string>("name")) {
            check(item.second);
        }
    }
    for (const auto &item: fixture.get_child("invalid_cases")) {
        BOOST_TEST_CONTEXT(item.second.get<std::string>("name")) {
            BOOST_CHECK_THROW(check(item.second), std::invalid_argument);
        }
    }
}

BOOST_AUTO_TEST_CASE (go_account_code_and_membership) {
    boost::property_tree::ptree fixture;
    boost::property_tree::read_json(std::string(TEST_DATA_DIR) + "nil_state_proofs.json", fixture);
    const auto &replacements = fixture.get_child("replacements");
    const auto singleton = std::find_if(replacements.begin(), replacements.end(), [](const auto &row) {
        return row.second.template get<std::string>("name") == "singleton";
    });
    BOOST_REQUIRE(singleton != replacements.end());
    const auto &test = singleton->second;
    auto pre = test.get_child("before");
    pre.erase("storage_present"); // Verify the account-only circuit key.
    const auto header = decode(pre.get<std::string>("block_data"));
    const auto expected_hash = decode(pre.get<std::string>("block_hash"));
    const auto record = decode(pre.get<std::string>("account_value"));
    const auto code = decode(test.get<std::string>("code"));
    const auto shard = test.get<std::uint32_t>("shard_id");
    std::array<std::uint8_t, 20> address;
    fill(address, decode(pre.get<std::string>("address")));
    constexpr std::size_t agreed_length = 70;
    auto prepare = [&](const auto &program, std::size_t n) {
        return nil_account_code_inputs<field>(header, expected_hash, shard, address, record, n, program);
    };
    const auto statement = prepare(code, agreed_length);
    BOOST_CHECK_EQUAL(statement.execution_code.length, agreed_length);
    BOOST_CHECK(std::ranges::equal(statement.execution_code.keccak, decode(test.get<std::string>("code_keccak"))));
    BOOST_CHECK(check_record(pre, false, generate_proof, &statement.membership_inputs));

    auto changed = code;
    changed.front() ^= 1;
    BOOST_CHECK_THROW(prepare(changed, agreed_length), std::invalid_argument);
    BOOST_CHECK_THROW(prepare(code, agreed_length - 1), std::invalid_argument);
    address.back() ^= 1;
    BOOST_CHECK_THROW(prepare(code, agreed_length), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE (go_membership_proofs) {
    boost::property_tree::ptree fixture;
    boost::property_tree::read_json(std::string(TEST_DATA_DIR) + "nil_state_proofs.json", fixture);
    for (const auto &item: fixture.get_child("cases")) {
        const auto &record = item.second;
        const auto name = record.get<std::string>("name");
        BOOST_TEST_CONTEXT(name) {
            const bool present = record.get<bool>("account_present") && record.get<bool>("storage_present", true);
            if (name == "singleton_account") {
                std::array<std::uint8_t, 20> address;
                fill(address, decode(record.get<std::string>("address")));
                const auto statement = nil_account_code_inputs<field>(
                    decode(record.get<std::string>("block_data")), decode(record.get<std::string>("block_hash")), 1,
                    address, decode(record.get<std::string>("account_value")), 0, {});
                BOOST_CHECK(
                    std::ranges::equal(statement.execution_code.keccak,
                                       decode("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")));
                BOOST_CHECK(check_record(record, false, false, &statement.membership_inputs));
            } else if (present) {
                BOOST_CHECK(check_record(record, name == "present_slot",
                                         generate_proof && name == "singleton_account_and_slot"));
            } else {
                // A proof of absence must not establish membership for an all-zero value.
                bool accepted = false;
                try {
                    accepted = check_record(record, false, false);
                } catch (const std::invalid_argument &) {
                    // A missing child, divergent extension or empty trie can have no complete membership shape.
                }
                BOOST_CHECK(!accepted);
            }
        }
    }
    for (const auto &item: fixture.get_child("invalid_cases")) {
        BOOST_TEST_CONTEXT(item.second.get<std::string>("name")) {
            BOOST_CHECK(!check_record(item.second, false, false));
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()
