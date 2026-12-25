#define BOOST_TEST_MODULE blueprint_ethereum_paris_storage

#include <iterator>
#include <vector>
#include <boost/test/unit_test.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/ethereum_paris_storage.hpp>

namespace {
    using namespace nil::blueprint::bbf;
    using namespace ethereum_rlp;
    using ethereum_paris_detail::paris_storage;

    struct storage_fixture {
        ethereum_keccak_claims claims;
        const digest empty = mpt::ethereum_state_trie_policy<> {}.empty_root();
        ethereum_authenticated_trie trie {empty, {}, claims};
    };
}    // namespace

BOOST_FIXTURE_TEST_CASE(secure_slot_keys_and_committed_values_match_py_trie, storage_fixture) {
    // HexaryTrie[keccak(key.to_bytes(32, 'big'))] = rlp.encode(value).
    const integer max_word = (integer(1) << 256) - 1;
    auto storage = trie.with_root(empty);
    paris_storage first(storage);
    std::uint64_t gas = 44300;
    BOOST_REQUIRE(first.store(0, 128, gas));
    BOOST_REQUIRE(first.store(max_word, max_word, gas));
    integer value;
    BOOST_REQUIRE(first.load(max_word, value, gas));
    BOOST_CHECK(value == max_word);
    BOOST_CHECK_EQUAL(gas, 0u);
    BOOST_CHECK(storage.root() == empty);
    BOOST_CHECK_EQUAL(first.commit(65300), 65300u);
    BOOST_CHECK(from_big_endian(storage.root()) ==
                integer("0x245574800b528a78b194986baf0fd78df56e218209224d8553fb41b85af066ce"));

    // A later transaction can authenticate the previous write without a new witness.
    auto next = trie.with_root(storage.root());
    paris_storage second(next);
    gas = 5000;
    BOOST_REQUIRE(second.load(0, value, gas));
    BOOST_CHECK(value == 128);
    BOOST_CHECK_EQUAL(gas, 2900u);
    BOOST_REQUIRE(second.store(0, 0, gas));
    BOOST_CHECK_EQUAL(gas, 0u);
    BOOST_CHECK_EQUAL(second.commit(26000), 21200u);
    BOOST_CHECK(from_big_endian(next.root()) ==
                integer("0x32550ed3e0fb61fa0852b98ee928109b7bc5c1c4e9278d57e4bf430729f8f3c5"));
    BOOST_CHECK(trie.root() == empty);
    BOOST_CHECK(storage.get(digest {}) == encode_uint(128));
}

BOOST_AUTO_TEST_CASE(net_storage_metering_matches_paris_vm) {
    // py-evm ParisVM running repeated PUSH1 value, PUSH1 0, SSTORE.
    // Exclude the two PUSH costs and compare the uncapped transaction refund.
    struct example {
        unsigned initial;
        std::vector<unsigned> writes;
        std::uint64_t cost, refund;
    };
    const example cases[] = {
        {0, {0}, 2200, 0},
        {0, {1, 1}, 22200, 0},
        {0, {1, 0}, 22200, 19900},
        {0, {1, 0, 1, 0}, 42300, 39800},
        {1, {0}, 5000, 4800},
        {1, {0, 0}, 5100, 4800},
        {1, {0, 1}, 5100, 2800},
        {1, {0, 2}, 5100, 0},
        {1, {2, 0}, 5100, 4800},
        {1, {2, 1}, 5100, 2800},
        {1, {0, 1, 0}, 8000, 7600},
        {1, {2, 3}, 5100, 0},
        {1, {2, 0, 3, 1}, 5300, 2800},
    };
    for (std::size_t i = 0; i < std::size(cases); ++i) {
        BOOST_TEST_CONTEXT("Storage sequence " << i) {
            const auto &test = cases[i];
            storage_fixture state;
            if (test.initial)
                state.trie.set(digest {}, encode_uint(test.initial));
            paris_storage tx(state.trie);
            std::uint64_t gas = 200000;
            for (auto value : test.writes)
                BOOST_REQUIRE(tx.store(0, value, gas));
            BOOST_CHECK_EQUAL(200000 - gas, test.cost);
            BOOST_CHECK_EQUAL(tx.commit(200000), 200000 - test.refund);
            const auto last = test.writes.back();
            BOOST_CHECK(state.trie.get(digest {}) == (last ? encode_uint(last) : bytes {}));
        }
    }
}

BOOST_FIXTURE_TEST_CASE(access_list_warmth_sentry_and_gas_boundaries, storage_fixture) {
    digest listed {};
    listed.back() = 7;
    integer value = 42;
    std::uint64_t gas = 2200;
    paris_storage tx(trie, {listed});
    BOOST_REQUIRE(tx.load(7, value, gas));
    BOOST_CHECK(value == 0);
    BOOST_CHECK_EQUAL(gas, 2100u);
    BOOST_REQUIRE(tx.load(8, value, gas));
    BOOST_CHECK_EQUAL(gas, 0u);
    gas = 99;
    BOOST_CHECK(!tx.load(8, value, gas));
    gas = 2099;
    BOOST_CHECK(!paris_storage(trie).load(7, value, gas));

    // Even an unchanged, warm slot requires more than the call stipend.
    gas = 2300;
    BOOST_CHECK(!paris_storage(trie, {listed}).store(7, 0, gas));
    gas = 2301;
    BOOST_REQUIRE(paris_storage(trie, {listed}).store(7, 0, gas));
    BOOST_CHECK_EQUAL(gas, 2201u);
    gas = 2301;
    BOOST_REQUIRE(paris_storage(trie).store(7, 0, gas));
    BOOST_CHECK_EQUAL(gas, 101u);
    gas = 22099;
    BOOST_CHECK(!paris_storage(trie).store(7, 1, gas));
    gas = 20000;
    BOOST_REQUIRE(paris_storage(trie, {listed}).store(7, 1, gas));
    BOOST_CHECK_EQUAL(gas, 0u);
    BOOST_CHECK(trie.root() == empty);
}

BOOST_FIXTURE_TEST_CASE(rollback_and_transaction_refund_cap, storage_fixture) {
    std::uint64_t gas = 25000;
    {
        paris_storage reverted(trie);
        BOOST_REQUIRE(reverted.store(0, 1, gas));
        BOOST_CHECK(!reverted.store(1, 2, gas));
    }
    BOOST_CHECK(trie.root() == empty);
    paris_storage tx(trie);
    gas = 25000;
    BOOST_REQUIRE(tx.store(0, 1, gas));
    BOOST_REQUIRE(tx.store(0, 0, gas));
    BOOST_CHECK_EQUAL(gas, 2800u);
    // Intrinsic 21000 + four PUSH1 + two SSTORE. Refund capped at floor(43212 / 5).
    BOOST_CHECK_EQUAL(tx.commit(43212), 34570u);
    BOOST_CHECK(trie.root() == empty);
}

BOOST_FIXTURE_TEST_CASE(reject_missing_paths_and_noncanonical_storage_values, storage_fixture) {
    std::uint64_t gas = 100000;
    integer value;
    ethereum_authenticated_trie missing(digest {}, {}, claims);
    BOOST_CHECK_THROW(paris_storage(missing).load(0, value, gas), std::invalid_argument);
    const integer overflow = integer(1) << 256;
    BOOST_CHECK_THROW(paris_storage(trie).load(-1, value, gas), std::invalid_argument);
    BOOST_CHECK_THROW(paris_storage(trie).store(overflow, 0, gas), std::invalid_argument);
    BOOST_CHECK_THROW(paris_storage(trie).store(0, -1, gas), std::invalid_argument);
    BOOST_CHECK_THROW(paris_storage(trie).store(0, overflow, gas), std::invalid_argument);
    const bytes invalid[] = {encode_uint(0), {0x00}, {0x82, 0, 1}, {0xc0}, encode_uint(overflow)};
    for (const auto &encoded : invalid) {
        trie.set(digest {}, encoded);
        BOOST_CHECK_THROW(paris_storage(trie).load(0, value, gas), std::invalid_argument);
        BOOST_CHECK_THROW(paris_storage(trie).store(0, 1, gas), std::invalid_argument);
    }
}
