#define BOOST_TEST_MODULE blueprint_zkevm_bbf_nil_mpt_trace

#include <algorithm>
#include <cstdint>
#include <fstream>
#include <iterator>
#include <span>
#include <string>
#include <vector>

#include <boost/algorithm/hex.hpp>
#include <boost/test/unit_test.hpp>

#include <nil/blueprint/zkevm_bbf/types/nil_byte_policy.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/alt_bn128.hpp>
#include <nil/blueprint/bbf/circuit_builder.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/nil_mpt_trace.hpp>
#include "circuit_test_fixture.hpp"

using namespace nil::blueprint::bbf;
using field = nil::blueprint::bbf::nil_byte_policy::field_type;
using replacement_builder =
    circuit_builder<field, zkevm_big_field::nil_storage_replacement, nil_storage_replacement_shape>;

namespace {
    std::vector<std::uint8_t> read_trace(const std::string &name) {
        std::ifstream in(std::string(TEST_DATA_DIR) + "nil_mpt_trace/" + name, std::ios::binary);
        BOOST_REQUIRE(in);
        return {std::istreambuf_iterator<char>(in), {}};
    }

    std::string hex_word(const nil_mpt_trace::word &word) {
        std::string result;
        boost::algorithm::hex_lower(word, std::back_inserter(result));
        return result;
    }
}    // namespace

BOOST_GLOBAL_FIXTURE(zkEVMGlobalFixture);
BOOST_FIXTURE_TEST_SUITE(nil_trace, CircuitTestFixture)

BOOST_AUTO_TEST_CASE(go_set_proof_round_trip) {
    const auto bytes = read_trace("replacement.bin");
    const auto trace = decode_nil_mpt_trace(bytes);
    BOOST_CHECK(encode_nil_mpt_trace(trace) == bytes);
    BOOST_CHECK_EQUAL(trace.trace_idx, 7u);
    BOOST_CHECK(trace.account.key == nil_mpt_trace::word {});
    BOOST_CHECK(trace.storage.key == nil_mpt_trace::word {});
    BOOST_CHECK_EQUAL(hex_word(trace.account.root_before),
                      "1a92736d0fac686c0bacf0d1d1aae844c666268958d35d497e2f3197e0dce04b");
    BOOST_CHECK_EQUAL(hex_word(trace.account.root_after),
                      "1e28da14200b7e45e7344874b4d60f75e5f1894cf59db2a4e838893f9572e2b7");
    BOOST_CHECK_EQUAL(hex_word(trace.storage.value_after),
                      "181716151413120908070605040302f1efdecdbcab9a8978675645342312f1ff");
    auto [shape, input] = nil_storage_replacement_from_trace<field>(trace);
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

    auto explicit_keys = trace;
    explicit_keys.trace_idx = 0xfedcba9876543210ULL;
    explicit_keys.account.key = trace.account.proof.key;
    explicit_keys.storage.key = trace.storage.proof.key;
    const auto decoded = decode_nil_mpt_trace(encode_nil_mpt_trace(explicit_keys));
    BOOST_CHECK_EQUAL(decoded.trace_idx, explicit_keys.trace_idx);
    BOOST_CHECK_NO_THROW(nil_storage_replacement_from_trace<field>(decoded));
}

BOOST_AUTO_TEST_CASE(marshalling_rejects_malformed_traces) {
    const auto bytes = read_trace("replacement.bin");
    for (std::size_t n = 0; n < bytes.size(); ++n)
        BOOST_CHECK_THROW(decode_nil_mpt_trace(std::span(bytes).first(n)), std::invalid_argument);
    auto extra = bytes;
    extra.push_back(0);
    BOOST_CHECK_THROW(decode_nil_mpt_trace(extra), std::invalid_argument);

    constexpr std::size_t set = 4 + 8 + 20 + 3 * 32 + 2 * nil_smart_contract_layout::encoded_size;
    auto rejects = [&](std::size_t offset, std::uint8_t value) {
        auto wrong = bytes;
        wrong.at(offset) = value;
        BOOST_CHECK_THROW(decode_nil_mpt_trace(wrong), std::invalid_argument);
    };
    rejects(3, '2');          // Unknown format version.
    rejects(set, 0);          // Read instead of Set.
    rejects(set + 4, 31);     // Key length.
    rejects(set + 37, 0);     // Empty path.
    rejects(set + 37, 66);    // Too many nodes.
    rejects(set + 41, 1);     // Oversized LE32 node length.

    auto trace = decode_nil_mpt_trace(bytes);
    auto &path = trace.storage.proof.path;
    path.front().resize(586);
    BOOST_CHECK_THROW(encode_nil_mpt_trace(trace), std::invalid_argument);
    path.clear();
    BOOST_CHECK_THROW(encode_nil_mpt_trace(trace), std::invalid_argument);
    path.resize(257, {1});    // The byte-sized count must not wrap.
    BOOST_CHECK_THROW(encode_nil_mpt_trace(trace), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(inconsistent_values_and_proofs) {
    const auto trace = decode_nil_mpt_trace(read_trace("replacement.bin"));
    auto rejects = [&](auto change) {
        auto wrong = trace;
        change(wrong);
        BOOST_CHECK_THROW(nil_storage_replacement_from_trace<field>(wrong), std::invalid_argument);
    };
    rejects([](auto &t) { t.address.back() ^= 1; });
    rejects([](auto &t) { t.account.value_before.back() ^= 1; });
    rejects([](auto &t) { t.account.value_after[0] ^= 1; });
    rejects([](auto &t) { t.account.value_after[20] = 2; });
    rejects([](auto &t) { t.account.value_after[nil_smart_contract_layout::storage_root_offset] ^= 1; });
    rejects([](auto &t) { t.account.key.front() = 1; });
    rejects([](auto &t) { t.storage.key.front() = 1; });
    rejects([](auto &t) { t.storage.proof.key.back() ^= 1; });
    rejects([](auto &t) { t.storage.proof.path.back().back() ^= 1; });
    rejects([](auto &t) { t.storage.value_before[0] ^= 1; });
    rejects([](auto &t) { t.storage.value_after[0] ^= 1; });
    rejects([](auto &t) { t.storage.value_after = t.storage.value_before; });
    rejects([](auto &t) { t.storage.root_before = {}; });
    rejects([](auto &t) {
        t.storage.root_before = {};
        std::fill_n(t.account.value_before.begin() + nil_smart_contract_layout::storage_root_offset, 32, 0);
    });
    rejects([](auto &t) { t.account.root_before = {}; });
    rejects([](auto &t) { t.account.root_after = {}; });
}

BOOST_AUTO_TEST_CASE(go_insertion_requires_an_absence_proof) {
    const auto bytes = read_trace("insertion.bin");
    const auto insertion = decode_nil_mpt_trace(bytes);
    BOOST_CHECK(encode_nil_mpt_trace(insertion) == bytes);
    BOOST_CHECK_THROW(nil_storage_replacement_from_trace<field>(insertion), std::invalid_argument);
}
BOOST_AUTO_TEST_SUITE_END()
