#define BOOST_TEST_MODULE blueprint_zkevm_bbf_nil_storage_replacement

#include <algorithm>
#include <array>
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
#include <nil/blueprint/zkevm_bbf/big_field/circuits/nil_storage_batch.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_block_hash.hpp>
#include "circuit_test_fixture.hpp"

namespace {
    using hash_type = nil::crypto3::hashes::poseidon<nil::blueprint::bbf::nil_byte_policy>;
    using namespace nil::blueprint::bbf;
    using field = hash_type::field_type;
    using replacement = zkevm_big_field::nil_storage_replacement<field, GenerationStage::assignment>;
    using batch_circuit = zkevm_big_field::nil_storage_batch<field, GenerationStage::assignment>;
    using batch_builder = circuit_builder<field, zkevm_big_field::nil_storage_batch, nil_storage_batch_shape>;
    using builder = circuit_builder<field, zkevm_big_field::nil_storage_replacement, nil_storage_replacement_shape>;
    using tree = boost::property_tree::ptree;
    using bytes = std::vector<std::uint8_t>;

    bytes decode(const std::string &text) {
        bytes out;
        boost::algorithm::unhex(text, std::back_inserter(out));
        return out;
    }

    template<typename Byte, std::size_t N>
    void fill(std::array<Byte, N> &out, const bytes &data) {
        if (N != data.size()) {
            throw std::invalid_argument("Invalid fixture field length");
        }
        std::copy(data.begin(), data.end(), out.begin());
    }

    nil_state_path read_path(const tree &entries, const std::array<std::uint8_t, 32> &key, std::size_t value_size,
                             replacement::proof_type &witness) {
        nil_state_path::proof_bytes nodes;
        for (const auto &entry: entries) {
            const auto &node = nodes.emplace_back(decode(entry.second.data()));
            witness.emplace_back(node.begin(), node.end());
        }
        return nil_state_path::parse(nodes, key, value_size);
    }

    nil_storage_replacement_shape read_endpoint(const tree &state, replacement::endpoint &end) {
        const auto header = decode(state.get<std::string>("block_data"));
        using state_membership = zkevm_big_field::nil_state_membership<field, GenerationStage::assignment>;
        nil_block_data_roots<std::uint8_t>::read(header);
        std::copy_n(header.begin() + state_membership::state_root_offset, 32, end.root.begin());
        std::array<std::uint8_t, 20> address;
        fill(address, decode(state.get<std::string>("address")));
        std::array<std::uint8_t, 32> account_key{}, slot;
        std::copy(address.begin(), address.end(), account_key.begin() + 12);
        fill(slot, decode(state.get<std::string>("storage_key")));
        nil_storage_replacement_shape shape;
        shape.account =
                read_path(state.get_child("account_proof"), account_key, replacement::account_size, end.account_proof);
        const auto &nodes = state.get_child("storage_proof");
        if (state.get<bool>("storage_present")) {
            fill(end.value, decode(state.get<std::string>("storage_value")));
            shape.storage = read_path(nodes, slot, 32, end.storage_proof);
        } else {
            if (!nodes.empty() || !state.get<std::string>("storage_value").empty()) {
                throw std::invalid_argument("Expected the empty storage trie in the fixture");
            }
            end.value.fill(0);
        }
        return shape;
    }

    struct update_fixture {
        nil_storage_replacement_shape shape;
        batch_circuit::update witness;
        nil_storage_change public_change;
        replacement::word before_root, after_root;
    };

    update_fixture read_update(const tree &step) {
        const auto &before = step.get_child("before");
        const auto &after = step.get_child("after");
        update_fixture result;
        replacement::endpoint pre, post;
        result.shape = read_endpoint(before, pre);
        read_endpoint(after, post);
        auto &change = result.public_change;
        fill(change.address, decode(before.get<std::string>("address")));
        fill(change.slot, decode(before.get<std::string>("storage_key")));
        fill(change.before, decode(before.get<std::string>("storage_value")));
        fill(change.after, decode(after.get<std::string>("storage_value")));
        auto &witness = result.witness;
        std::copy(change.address.begin(), change.address.end(), witness.address.begin());
        std::copy(change.slot.begin(), change.slot.end(), witness.slot.begin());
        witness.before_value = pre.value;
        witness.after_value = post.value;
        witness.before = {std::move(pre.account_proof), std::move(pre.storage_proof)};
        witness.after = {std::move(post.account_proof), std::move(post.storage_proof)};
        result.before_root = pre.root;
        result.after_root = post.root;
        return result;
    }
} // namespace

BOOST_GLOBAL_FIXTURE(zkEVMGlobalFixture);

BOOST_FIXTURE_TEST_SUITE(nil_state, CircuitTestFixture)

BOOST_AUTO_TEST_CASE (go_existing_storage_replacement) {
    tree fixture;
    boost::property_tree::read_json(std::string(TEST_DATA_DIR) + "nil_state_proofs.json", fixture);
    for (const auto &item: fixture.get_child("replacements")) {
        const auto &test = item.second;
        const auto name = test.get<std::string>("name");
        BOOST_TEST_CONTEXT(name) {
            const auto &before = test.get_child("before");
            replacement::input_type input{};
            fill(input.address, decode(before.get<std::string>("address")));
            fill(input.slot, decode(before.get<std::string>("storage_key")));
            const auto shape = read_endpoint(before, input.before);
            read_endpoint(test.get_child("after"), input.after);
            builder b(shape);
            auto [assignment, component, desc] = b.assign(input);
            BOOST_CHECK_EQUAL(b.is_satisfied(assignment, {.thread_pool_size = 1}), test.get<bool>("accepted"));
            if (name == "singleton") {
                const auto &after = test.get_child("after");
                const auto pre_header = decode(before.get<std::string>("block_data"));
                const auto post_header = decode(after.get<std::string>("block_data"));
                const auto pre_hash = decode(before.get<std::string>("block_hash"));
                const auto post_hash = decode(after.get<std::string>("block_hash"));
                const auto shard = test.get<std::uint32_t>("shard_id");
                nil_storage_change change;
                fill(change.address, decode(before.get<std::string>("address")));
                fill(change.slot, decode(before.get<std::string>("storage_key")));
                fill(change.before, decode(before.get<std::string>("storage_value")));
                fill(change.after, decode(after.get<std::string>("storage_value")));
                const auto statement = nil_verified_storage_replacement_inputs<field>(pre_header, pre_hash, post_header,
                    post_hash, shard, change);
                BOOST_REQUIRE_EQUAL(statement[0].size(), replacement::statement_size);
                BOOST_CHECK_THROW(nil_verified_storage_replacement_inputs<field>(post_header, post_hash, pre_header,
                                      pre_hash, shard, change),
                                  std::invalid_argument);
                auto other_parent = post_header;
                other_parent[nil_block_data_roots<std::uint8_t>::previous_block_offset] ^= 1;
                hash_type::digest_type other_hash = nil::crypto3::hash<hash_type>(other_parent);
                std::copy_n(post_hash.begin(), 2, other_hash.begin());
                BOOST_CHECK_THROW(nil_verified_storage_replacement_inputs<field>(pre_header, pre_hash, other_parent,
                                      other_hash, shard, change),
                                  std::invalid_argument);
                for (auto offset:
                     {
                         replacement::before_root_offset, replacement::after_root_offset, replacement::address_offset,
                         replacement::slot_offset, replacement::before_value_offset, replacement::after_value_offset
                     }) {
                    assignment.public_input(0, offset) += 1;
                    BOOST_CHECK(!b.is_satisfied(assignment, {.thread_pool_size = 1}));
                    assignment.public_input(0, offset) -= 1;
                }
                if (generate_proof) {
                    auto wrong_root = statement;
                    wrong_root[0][replacement::after_root_offset] += 1;
                    BOOST_REQUIRE(check_proof<field>(b.get_circuit(), assignment, desc,
                                                     {{statement, true}, {wrong_root, false}}));
                }
            }
        }
    }
}

BOOST_AUTO_TEST_CASE (go_first_and_last_storage_slot) {
    tree fixture;
    boost::property_tree::read_json(std::string(TEST_DATA_DIR) + "nil_state_proofs.json", fixture);
    for (const auto &entry: fixture.get_child("first_and_last")) {
        const auto &test = entry.second;
        const auto &pre = test.get_child("before");
        const auto &post = test.get_child("after");
        const bool insert = test.get<std::string>("name") == "insert_first";
        BOOST_TEST_CONTEXT(test.get<std::string>("name")) {
            replacement::input_type input{};
            nil_storage_change change{};
            fill(change.address, decode(pre.get<std::string>("address")));
            fill(change.slot, decode(pre.get<std::string>("storage_key")));
            std::copy(change.address.begin(), change.address.end(), input.address.begin());
            std::copy(change.slot.begin(), change.slot.end(), input.slot.begin());
            const auto first = read_endpoint(pre, input.before);
            const auto last = read_endpoint(post, input.after);
            auto shape = insert ? last : first;
            shape.kind = insert ? nil_storage_update_kind::insert_first : nil_storage_update_kind::delete_last;
            BOOST_REQUIRE(pre.get<bool>("storage_present") == !insert);
            BOOST_REQUIRE(post.get<bool>("storage_present") == insert);
            BOOST_REQUIRE(input.before.root != input.after.root);
            builder b(shape);
            auto [assignment, component, desc] = b.assign(input);
            BOOST_REQUIRE(b.is_satisfied(assignment, {.thread_pool_size = 1}));

            const auto statement = nil_verified_storage_replacement_inputs<field>(
                decode(pre.get<std::string>("block_data")), decode(pre.get<std::string>("block_hash")),
                decode(post.get<std::string>("block_data")), decode(post.get<std::string>("block_hash")),
                test.get<std::uint32_t>("shard_id"), change);
            for (auto index: {
                     replacement::address_offset, replacement::slot_offset, replacement::before_value_offset,
                     replacement::after_value_offset
                 }) {
                assignment.public_input(0, index) += 1;
                BOOST_CHECK(!b.is_satisfied(assignment, {.thread_pool_size = 1}));
                assignment.public_input(0, index) -= 1;
            }
            // Both account proofs are valid and show the same materialized
            // zero. The designated empty side must still have an empty root.
            auto occupied = input;
            auto &empty_side = insert ? occupied.before : occupied.after;
            empty_side = insert ? input.after : input.before;
            empty_side.storage_proof.clear();
            auto [bad, ignored, info] = b.assign(occupied);
            BOOST_CHECK(!b.is_satisfied(bad, {.thread_pool_size = 1}));

            auto wrong_shape = shape;
            wrong_shape.storage = shape.account; // multi-node path
            BOOST_CHECK_THROW(replacement::get_minimal_requirements(wrong_shape), std::invalid_argument);
            if (generate_proof) {
                auto wrong = statement;
                wrong[0][replacement::after_root_offset] += 1;
                BOOST_REQUIRE(
                    check_proof<field>(b.get_circuit(), assignment, desc, {{statement, true}, {wrong, false}}));
            }
        }
    }
}

BOOST_AUTO_TEST_CASE (go_ordered_storage_batch) {
    tree fixture;
    boost::property_tree::read_json(std::string(TEST_DATA_DIR) + "nil_state_proofs.json", fixture);
    for (const auto &entry: fixture.get_child("batches")) {
        const auto &example = entry.second;
        BOOST_TEST_CONTEXT(example.get<std::string>("name")) {
            const auto pre_header = decode(example.get<std::string>("before.block_data"));
            const auto pre_hash = decode(example.get<std::string>("before.block_hash"));
            const auto post_header = decode(example.get<std::string>("after.block_data"));
            const auto post_hash = decode(example.get<std::string>("after.block_hash"));
            const auto shard = example.get<std::uint32_t>("shard_id");
            const auto verified = nil_verified_header_pair(pre_header, pre_hash, post_header, post_hash, shard);
            batch_circuit::input_type input;
            std::copy(verified.before.smart_contracts_root.begin(), verified.before.smart_contracts_root.end(),
                      input.before_root.begin());
            std::copy(verified.after.smart_contracts_root.begin(), verified.after.smart_contracts_root.end(),
                      input.after_root.begin());
            nil_storage_batch_shape shape;
            std::vector<nil_storage_change> changes;
            for (const auto &item: example.get_child("updates")) {
                auto update = read_update(item.second);
                if (!shape.empty()) {
                    input.intermediate_roots.push_back(update.before_root);
                }
                shape.push_back(std::move(update.shape));
                input.updates.push_back(std::move(update.witness));
                changes.push_back(update.public_change);
            }
            batch_builder b(shape);
            auto [assignment, component, desc] = b.assign(input);
            BOOST_REQUIRE(b.is_satisfied(assignment, {.thread_pool_size = 1}));
            auto reject = [&](auto changed) {
                auto [bad, ignored, info] = b.assign(changed);
                BOOST_CHECK(!b.is_satisfied(bad, {.thread_pool_size = 1}));
            };
            const auto statement = nil_verified_storage_batch_inputs<field>(pre_header, pre_hash, post_header,
                                                                            post_hash, shard, shape.size(), changes);
            BOOST_REQUIRE_EQUAL(statement[0].size(), 64 + 116 * changes.size());
            BOOST_CHECK_THROW(nil_verified_storage_batch_inputs<field>(pre_header, pre_hash, post_header, post_hash,
                                                                       shard, shape.size() + 1, changes),
                              std::invalid_argument);
            auto wrong = statement;
            if (shape.empty()) {
                auto unequal = input;
                unequal.after_root[0] += 1;
                reject(unequal);
                unequal.before_root[0] = unequal.after_root[0] = 256;
                reject(unequal);
                wrong[0][32] += 1;
            } else {
                BOOST_REQUIRE_EQUAL(shape.size(), 2);
                auto reordered = input;
                std::swap(reordered.updates[0], reordered.updates[1]);
                reject(reordered);
                auto disconnected = read_update(example.get_child("disconnected_update"));
                BOOST_REQUIRE(disconnected.after_root == input.after_root);
                BOOST_REQUIRE(disconnected.before_root != input.intermediate_roots[0]);
                auto broken = input;
                broken.updates.back() = disconnected.witness;
                reject(broken);
                broken.intermediate_roots[0] = disconnected.before_root;
                reject(broken);
                std::swap(changes[0], changes[1]);
                wrong = nil_verified_storage_batch_inputs<field>(pre_header, pre_hash, post_header, post_hash, shard,
                                                                 shape.size(), changes);
            }
            if (generate_proof) {
                BOOST_REQUIRE(
                    check_proof<field>(b.get_circuit(), assignment, desc, {{statement, true}, {wrong, false}}));
            }
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()
