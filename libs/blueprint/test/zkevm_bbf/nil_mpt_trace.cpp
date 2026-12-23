#define BOOST_TEST_MODULE blueprint_zkevm_bbf_nil_mpt_trace

#include <fstream>
#include <string>

#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/fields/arithmetic_params/alt_bn128.hpp>
#include <nil/blueprint/bbf/circuit_builder.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/nil_mpt_trace.hpp>
#include "traces.pb.h"
#include "circuit_test_fixture.hpp"

using namespace nil::blueprint::bbf;
using field = nil_poseidon::field_type;
using replacement_builder =
    circuit_builder<field, zkevm_big_field::nil_storage_replacement, nil_storage_replacement_shape>;

BOOST_GLOBAL_FIXTURE(zkEVMGlobalFixture);
BOOST_FIXTURE_TEST_SUITE(nil_trace, CircuitTestFixture)

BOOST_AUTO_TEST_CASE(go_set_proof_round_trip) {
    std::ifstream in(std::string(TEST_DATA_DIR) + "nil_mpt_trace/replacement.pb", std::ios::binary);
    executionproofs::MPTTraces trace;
    BOOST_REQUIRE(in && trace.ParseFromIstream(&in));
    auto [shape, input] = nil_storage_replacement_from_trace<field>(trace);
    const auto &account = trace.contract_trie_traces(0);
    const auto &slot = trace.storage_traces_by_account().begin()->second.updates_traces(0);
    const std::string zero = "0x" + std::string(64, '0');
    BOOST_CHECK_EQUAL(account.key(), zero);
    BOOST_CHECK_EQUAL(slot.key(), zero);
    BOOST_REQUIRE_EQUAL(shape.account.nodes.size(), 3);
    BOOST_REQUIRE_EQUAL(shape.storage.nodes.size(), 3);
    BOOST_CHECK(input.slot[28] == 0xa1 && input.slot[31] == 0xde);
    BOOST_CHECK(input.before.value[0] == 0 && input.after.value[0] == 0x18 && input.after.value[31] == 0xff);

    replacement_builder builder(shape);
    auto [assignment, component, desc] = builder.assign(input);
    BOOST_REQUIRE(builder.is_satisfied(assignment, {.thread_pool_size = 1}));
    if (generate_proof) {
        proof_public_input<field> statement(1);
        auto append = [&](const auto &bytes) { statement[0].insert(statement[0].end(), bytes.begin(), bytes.end()); };
        append(input.before.root);
        append(input.after.root);
        append(input.address);
        append(input.slot);
        append(input.before.value);
        append(input.after.value);
        auto other = statement;
        other[0][32] += 1;
        BOOST_REQUIRE(check_proof<field>(builder.get_circuit(), assignment, desc, {{statement, true}, {other, false}}));
    }

    auto rejects = [&](auto change) {
        auto wrong = trace;
        auto &group = wrong.mutable_storage_traces_by_account()->begin()->second;
        change(wrong, *wrong.mutable_contract_trie_traces(0), *group.mutable_updates_traces(0));
        BOOST_CHECK_THROW(nil_storage_replacement_from_trace<field>(wrong), std::invalid_argument);
    };
    rejects([](auto &t, auto &, auto &) { t.set_proto_hash("other"); });
    rejects([](auto &t, auto &, auto &) { t.add_contract_trie_traces(); });
    rejects(
        [](auto &t, auto &, auto &) { t.mutable_storage_traces_by_account()->begin()->second.add_updates_traces(); });
    rejects([](auto &, auto &a, auto &) { a.clear_value_before(); });
    rejects([](auto &, auto &a, auto &) { a.mutable_value_before()->set_request_id(14); });
    rejects([](auto &, auto &a, auto &) { a.mutable_value_after()->set_address("0x" + std::string(40, '1')); });
    rejects([](auto &, auto &a, auto &) { a.mutable_value_after()->mutable_storage_root()->back() ^= 1; });
    rejects([](auto &, auto &, auto &s) { s.set_key("0x" + std::string(64, '3')); });
    rejects([](auto &, auto &, auto &s) { s.mutable_ssz_proof()->at(0) = 0; });      // read instead of Set
    rejects([](auto &, auto &, auto &s) { s.mutable_ssz_proof()->at(36) ^= 1; });    // embedded key
    rejects([](auto &, auto &, auto &s) { s.mutable_ssz_proof()->append(1, '\0'); });
    rejects([](auto &, auto &, auto &s) { s.mutable_ssz_proof()->resize(42); });
    rejects([](auto &, auto &, auto &s) { s.mutable_ssz_proof()->back() ^= 1; });
    rejects([](auto &, auto &, auto &s) { s.mutable_value_before()->clear_word_parts(); });
    rejects([](auto &, auto &, auto &s) { s.mutable_value_before()->set_word_parts(0, 1); });
    rejects([](auto &, auto &, auto &s) { s.mutable_value_after()->set_word_parts(0, 1); });
    rejects([&](auto &, auto &, auto &s) { s.set_root_before(zero); });    // absent before differs from stored zero
    rejects([&](auto &, auto &a, auto &s) {
        a.mutable_value_before()->set_storage_root(zero);
        s.set_root_before(zero);
    });
    rejects([&](auto &, auto &a, auto &) { a.set_root_before(zero); });
    rejects([&](auto &, auto &a, auto &) { a.set_root_after(zero); });
}
BOOST_AUTO_TEST_CASE(go_insertion_requires_an_absence_proof) {
    std::ifstream in(std::string(TEST_DATA_DIR) + "nil_mpt_trace/insertion.pb", std::ios::binary);
    executionproofs::MPTTraces insertion;
    BOOST_REQUIRE(in && insertion.ParseFromIstream(&in));
    BOOST_CHECK_THROW(nil_storage_replacement_from_trace<field>(insertion), std::invalid_argument);
}
BOOST_AUTO_TEST_SUITE_END()
