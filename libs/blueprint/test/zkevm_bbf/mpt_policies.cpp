#define BOOST_TEST_MODULE blueprint_zkevm_bbf_mpt_policies

#include <algorithm>
#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include <boost/algorithm/hex.hpp>
#include <boost/test/unit_test.hpp>

#include <nil/crypto3/hash/algorithm/hash.hpp>
#include <nil/crypto3/hash/keccak.hpp>
#include <nil/crypto3/hash/poseidon.hpp>
#include <nil/crypto3/hash/sha2.hpp>

#include <nil/blueprint/zkevm_bbf/loaders/ethereum_authenticated_trie.hpp>
#include <nil/blueprint/zkevm_bbf/types/mpt_policies.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_byte_policy.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_state_path.hpp>

namespace bbf = nil::blueprint::bbf;
namespace mpt = bbf::mpt;
namespace generic = nil::crypto3::containers::mpt;

using sha_trie = mpt::nil_authenticated_trie<nil::crypto3::hashes::sha2<256>>;
using sha_policy = sha_trie::policy_type;
using nil_trie = mpt::nil_authenticated_trie<nil::crypto3::hashes::poseidon<bbf::nil_byte_policy>>;
using nil_policy = nil_trie::policy_type;

static_assert(generic::StateTriePolicy<mpt::ethereum_authenticated_trie::policy_type>);
static_assert(generic::StateTriePolicy<sha_policy>);
static_assert(generic::StateTriePolicy<nil_policy>);
static_assert(generic::OrderedTriePolicy<mpt::ethereum_authenticated_trie::policy_type>);
static_assert(generic::OrderedTriePolicy<sha_policy>);
static_assert(generic::OrderedTriePolicy<nil_policy>);
static_assert(!generic::StateTriePolicy<generic::native_trie_observer>);
static_assert(!generic::OrderedTriePolicy<generic::native_trie_observer>);
static_assert(!generic::TrieHash<nil::crypto3::hashes::sha2<512>>);
static_assert(std::same_as<sha_trie::hash_type, nil::crypto3::hashes::sha2<256>>);

namespace {
    using mpt::bytes;
    using mpt::digest;

    digest slot(std::uint8_t index) {
        digest key {};
        key.back() = index;
        return key;
    }

    std::string hex_root(const digest &root) {
        std::string result;
        boost::algorithm::hex_lower(root, std::back_inserter(result));
        return result;
    }

    template<typename Policy>
    void check_storage_roots(const bytes &zero, const std::array<const char *, 8> &roots) {
        using trie = mpt::authenticated_trie<Policy>;
        const Policy policy;
        const auto empty = policy.empty_root();
        trie tree(empty, {});
        auto value = [&](std::uint8_t v) {
            bytes encoded(zero.size());
            encoded.front() = v;
            return encoded;
        };
        auto change = [&](const digest &key, const bytes &payload, const char *expected) {
            tree.set(key, payload);
            BOOST_CHECK_EQUAL(hex_root(tree.root()), expected);
            BOOST_CHECK(tree.get(key) == payload);
        };

        // Slots 1 and 14 share 63 nibbles in Nil and one after Ethereum's Keccak.
        // Slot 16 splits the extension in both tries.
        const auto a = slot(1), b = slot(14), c = slot(16);
        change(a, value(5), roots[0]);
        change(b, value(7), roots[1]);
        const auto pair = tree.root();
        auto path = tree.prove(a);
        BOOST_REQUIRE_EQUAL(path.size(), 3u);
        BOOST_CHECK(policy.hash(path.front()) == pair);
        trie sparse(pair, path);
        BOOST_CHECK(sparse.get(a) == value(5));
        BOOST_CHECK_THROW(sparse.get(b), std::invalid_argument);
        // A membership proof alone lacks the sibling needed to collapse the branch.
        BOOST_CHECK_THROW(sparse.set(a, {}), std::invalid_argument);
        BOOST_CHECK(sparse.root() == pair);
        path.back().back() ^= 1;
        BOOST_CHECK_THROW(trie(pair, path).get(a), std::invalid_argument);
        path.pop_back();
        BOOST_CHECK_THROW(trie(pair, path).get(a), std::invalid_argument);

        trie insertion(pair, tree.prove(c));
        BOOST_CHECK(insertion.get(c).empty());
        insertion.set(c, value(11));
        change(c, value(11), roots[2]);
        BOOST_CHECK(insertion.root() == tree.root());
        trie replacement(tree.root(), tree.prove(a));
        replacement.set(a, value(13));
        change(a, value(13), roots[3]);
        BOOST_CHECK(replacement.root() == tree.root());
        BOOST_CHECK(tree.with_root(pair).get(a) == value(5));

        change(c, {}, roots[4]);
        auto witnesses = tree.prove(b);
        const auto sibling = tree.prove(a);
        BOOST_REQUIRE_EQUAL(sibling.size(), 3u);
        witnesses.push_back(sibling.back());
        trie deletion(tree.root(), witnesses);
        deletion.set(b, {});
        change(b, {}, roots[5]);
        BOOST_CHECK(deletion.root() == tree.root());
        BOOST_CHECK_EQUAL(tree.prove(a).size(), 1u);
        BOOST_CHECK(tree.get(a) == value(13));
        change(a, {}, roots[6]);
        BOOST_CHECK(tree.root() == empty);
        BOOST_CHECK(tree.prove(a).empty());
        // Raw trie semantics distinguish a nonempty encoding of zero from deletion.
        change(a, zero, roots[7]);
        auto invalid = tree.prove(a);
        BOOST_REQUIRE_EQUAL(invalid.size(), 1u);
        invalid.front().front() = 0xff;
        BOOST_CHECK_THROW(trie(policy.hash(invalid.front()), invalid).get(a), std::invalid_argument);
    }

    template<typename Policy>
    void check_body_roots(const std::array<const char *, 4> &roots) {
        std::vector<bytes> records;
        auto check = [&](const char *expected) {
            BOOST_CHECK_EQUAL(hex_root(mpt::ordered_trie_root<Policy>(records)), expected);
        };
        check(roots[0]);

        // Nil's singleton SSZ leaves are 31 and 32 bytes, exercising inline and hashed roots.
        records.push_back({'1', '2', '3', '4', '5', '6', '7', '8'});
        check(roots[1]);
        records.front().push_back('9');
        check(roots[2]);

        // Cross both the RLP single-byte boundary and the first little-endian carry.
        records.clear();
        for (unsigned i = 0; i <= 256; ++i) {
            records.push_back({static_cast<std::uint8_t>(i), static_cast<std::uint8_t>(i >> 8)});
        }
        check(roots[3]);
    }

    template<typename Policy>
    void check_child_blocks_root(const char *expected) {
        std::vector<digest> children;
        BOOST_CHECK(mpt::nil_child_blocks_root<Policy>(children) == digest {});
        // The shard IDs run from 0x0001 through 0x0101.
        for (unsigned i = 1; i <= 257; ++i) {
            auto &child = children.emplace_back();
            child[30] = static_cast<std::uint8_t>(i >> 8);
            child[31] = static_cast<std::uint8_t>(i);
        }
        BOOST_CHECK_EQUAL(hex_root(mpt::nil_child_blocks_root<Policy>(children)), expected);
        children.resize(65536);
        BOOST_CHECK_THROW(mpt::nil_child_blocks_root<Policy>(children), std::invalid_argument);
    }

    template<typename Policy>
    void check_account(const char *expected) {
        using trie = mpt::authenticated_trie<Policy>;
        trie accounts({}, {});
        bytes address(20), record(mpt::nil_smart_contract_layout::encoded_size);
        address.back() = record[19] = 1;
        accounts.set(address, record);
        // SSZ SmartContract keyed by the address left-padded to 32 bytes.
        BOOST_CHECK_EQUAL(hex_root(accounts.root()), expected);
        BOOST_CHECK(accounts.get(slot(1)) == record);
        BOOST_CHECK_THROW(accounts.get(bytes(19)), std::invalid_argument);
        BOOST_CHECK_THROW(accounts.set(address, bytes(record.size() - 1)), std::invalid_argument);
        auto malformed = accounts.prove(address);
        BOOST_REQUIRE_EQUAL(malformed.size(), 1u);
        malformed.front().at(1) = 9;    // The first SSZ offset must be 8.
        const auto root = Policy {}.hash(malformed.front());
        BOOST_CHECK_THROW(trie(root, malformed).get(address), std::invalid_argument);
    }
}    // namespace

BOOST_AUTO_TEST_CASE(ordered_body_roots) {
    // Ethereum uses py-trie 3.0.0 HexaryTrie[rlp.encode(i)].
    check_body_roots<mpt::ethereum_state_trie_policy<>>(
        {"56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
         "b74647568cadec17ba4f6a4cdd5d7f13bc86c711c32c01ee2830964e70e973f7",
         "50da6f29ad295fbf3b9a23b3ee3eace366945a6c7084fd0ae3385c7781d93ca5",
         "09fb3f8f6c919f2e07ae1f383c8d90dbabcffdbe101b0da09998e3a9ffc4a66f"});
    // Independently encoded SSZ nodes with Python hashlib.sha256 and little-endian uint64 keys.
    check_body_roots<sha_policy>({"0000000000000000000000000000000000000000000000000000000000000000",
                                  "0000080000001600000006000000000000000000000000003132333435363738",
                                  "8296fb6f27d532e28429564f644ef9a531c1573c6b853af9e1841a433e3597bf",
                                  "9ee7a33f97beb87d6c5274c3b4f5d6515938809d00547b17a93b5d74aad9c164"});
}

BOOST_AUTO_TEST_CASE(nil_child_shard_ids_are_one_based_and_big_endian) {
    check_child_blocks_root<sha_policy>("46d6a2d32cfea1df8bba2c0c2d3d1740958487037726ef537deaef3acdcf7bee");
}

BOOST_AUTO_TEST_CASE(ordered_keys_and_hash_schedule) {
    // The branch under A has an extension B0 and two leaves, followed by
    // the leaf under C. The sorted walk must retain the original value indices.
    const std::array<std::size_t, 3> sizes {32, 40, 52};
    std::vector<std::size_t> hashes;
    auto visit = [&](std::size_t size) { hashes.push_back(size); };
    mpt::nil_trie_detail::node_sizes<decltype(visit)> policy {sizes, visit};
    std::array<bytes, 3> keys {bytes {0xab, 0x01}, bytes {0xc0}, bytes {0xab, 0x00}};
    auto key = [&](std::size_t i) { return keys.at(i); };
    mpt::ordered_root(keys.size(), key, policy);
    const std::vector<std::size_t> expected {67, 47, 137, 48, 55, 137};
    BOOST_CHECK(hashes == expected);

    hashes.clear();
    keys[1] = keys[0];
    BOOST_CHECK_THROW(mpt::ordered_root(keys.size(), key, policy), std::invalid_argument);
    keys[1] = {0xab};
    BOOST_CHECK_THROW(mpt::ordered_root(keys.size(), key, policy), std::invalid_argument);
    BOOST_CHECK(hashes.empty());
}

BOOST_AUTO_TEST_CASE(ethereum_secure_trie) {
    using policy = mpt::ethereum_state_trie_policy<>;
    // py-trie 3.0.0 HexaryTrie with keccak(slot.to_bytes(32, "big")) and rlp.encode(value).
    check_storage_roots<policy>(bytes {0x80},
                                {"507dc864c12c35fa19f6a8c824601ce2f1bedd1fdf454c2df2f2a7ce411a6d6f",
                                 "f4586df1ede04d6c1429a2f459e8814c26000628d827af9899413730d356b270",
                                 "2594ceeea6711b8278e7d08e2615aa2c4c50bf09dd6240df5dca72b749a92969",
                                 "2e9dcb0426494064705ed3b0afeab1a0ac620a43c54aa263c811cc7abf5a1632",
                                 "eea557e52d8b1ba3dace790cd14b5808783a3205e22714a01105bc8765614162",
                                 "2a42f7815e0c850e8f490bf544fbdca1fb090400aae57e0e33baf31afd615993",
                                 "56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                                 "b831f0192d547189cd866964971e8e82b70b38570c785dc2c1f675f34a29f702"});
}

BOOST_AUTO_TEST_CASE(ethereum_custom_hash_applies_to_secure_keys_witnesses_and_ordered_roots) {
    using policy = mpt::ethereum_state_trie_policy<nil::crypto3::hashes::sha2<256>>;
    using tree = mpt::authenticated_trie<policy>;
    using bbf::ethereum_rlp::encode_bytes;
    const policy sha256;
    const auto empty = sha256.empty_root();
    BOOST_CHECK_EQUAL(hex_root(empty), "76be8b528d0075f7aae98d6fa57a6d3c83ae480a8469e668d7b0af968995ac71");
    BOOST_CHECK(mpt::ordered_trie_root<policy>({}) == empty);

    // Python hashlib and rlp. A singleton root is SHA256(RLP([0x20 || SHA256(key), value])).
    tree state(empty, {});
    auto storage = state.with_root(empty);
    const auto key = slot(7);
    const bytes value {5}, owner(20, 0xaa);
    storage.set(key, value);
    BOOST_CHECK_EQUAL(hex_root(storage.root()), "77a07f016ce3d0437320a05d10ec3510691da398eac8149885289ee2549933ae");
    const auto account =
        bbf::ethereum_rlp::encode_list({{0x80}, value, encode_bytes(storage.root()), encode_bytes(sha256.hash({}))});
    state.set(owner, account);
    BOOST_CHECK_EQUAL(hex_root(state.root()), "62bfacee9eae01a376ba21e5a80aceb5669e8236efd047e344535b58721b4985");

    auto witness = state.prove(owner);
    const auto path = storage.prove(key);
    witness.insert(witness.end(), path.begin(), path.end());
    tree replay(state.root(), witness);
    BOOST_CHECK(replay.get(owner) == account);
    BOOST_CHECK(replay.with_root(storage.root()).get(key) == value);
    BOOST_CHECK_THROW(mpt::ethereum_authenticated_trie(state.root(), witness).get(owner), std::invalid_argument);

    // RLP(0) = 0x80 and RLP(1) = 0x01. Branch slot 8 embeds a 31-byte leaf,
    // while slot 0 holds the SHA-256 digest of a 32-byte leaf.
    const std::array<bytes, 2> records {bytes(28, 5), bytes(29, 7)};
    const auto ordered = mpt::ordered_trie_root<policy>(records);
    BOOST_CHECK_EQUAL(hex_root(ordered), "aa270dec4a64fe173ebf5516563f354205f01ebf1c564c42eba4c2833cb9e419");

    struct observer : generic::native_trie_observer {
        std::vector<digest> hashes;
        void observe_hash(mpt::view, const digest &result) {
            hashes.push_back(result);
        }
    } claims;
    using observed = mpt::ethereum_state_trie_policy<policy::hash_type, observer &>;
    BOOST_CHECK(mpt::ordered_trie_root(records, observed {claims}) == ordered);
    // Neither the inline leaf nor either ordered index generates a hash claim.
    BOOST_REQUIRE_EQUAL(claims.hashes.size(), 2u);
    BOOST_CHECK(claims.hashes.back() == ordered);
}

BOOST_AUTO_TEST_CASE(ethereum_embedded_children_cross_the_hash_threshold) {
    // py-trie with two paths differing only in the final nibble. The witness
    // consists of one extension with a nested branch and two nested leaves.
    const std::string encoded =
        "f7a01b10e2d527612073b26eecdfd717e6a320cf44b4afac2b0732d9fcbe2b7fa0cf"
        "d5808080808080c22005c22007808080808080808080";
    bytes root;
    boost::algorithm::unhex(encoded, std::back_inserter(root));
    const mpt::ethereum_state_trie_policy<> policy;
    mpt::ethereum_authenticated_trie tree(policy.hash(root), {root});
    const auto key = slot(1);
    BOOST_REQUIRE(tree.get(key) == bytes {5});
    tree.set(key, bytes(9, 5));
    BOOST_CHECK_EQUAL(hex_root(tree.root()), "927013903feffeb51f2572cfd496126a87fe78ec2b170ba8d8b69d0103a1a055");
    const auto inline_path = tree.prove(key);
    BOOST_REQUIRE_EQUAL(inline_path.size(), 3u);
    BOOST_CHECK_EQUAL(inline_path[1].size(), 31u);
    tree.set(key, bytes(10, 5));
    BOOST_CHECK_EQUAL(hex_root(tree.root()), "fcddaca8c9a98b1528dd97bbad0c9846825e716bb7c0918d269fe38894923b44");
    const auto hashed_path = tree.prove(key);
    BOOST_REQUIRE_EQUAL(hashed_path.size(), 3u);
    BOOST_CHECK_EQUAL(hashed_path[1].size(), 32u);
    BOOST_CHECK_THROW(mpt::ethereum_authenticated_trie(tree.root(), {hashed_path.front()}).get(key),
                      std::invalid_argument);
    tree.set(key, {});
    BOOST_CHECK_EQUAL(hex_root(tree.root()), "8673b8586f27ca0b68edaa4a967177accdb4f6ee5c10b491c5833bdeecbf5ee8");

    // The sibling is visited only when deleting the selected leaf. At depth 64
    // its key must be empty, so a one-nibble path must fail before changing the root.
    auto invalid = encoded;
    invalid.replace(invalid.find("c22007"), 6, "c23107");
    bytes bad;
    boost::algorithm::unhex(invalid, std::back_inserter(bad));
    const auto old_root = policy.hash(bad);
    mpt::ethereum_authenticated_trie malformed(old_root, {bad});
    BOOST_REQUIRE(malformed.get(key) == bytes {5});
    BOOST_CHECK_THROW(malformed.set(key, {}), std::invalid_argument);
    BOOST_CHECK(malformed.root() == old_root);
}

BOOST_AUTO_TEST_CASE(nil_ssz_trie) {
    // SSZ storage values are little-endian uint256. Hash each encoded node with SHA-256.
    check_storage_roots<sha_policy>(bytes(32),
                                    {"e52148598cf4b357c90228518ee644c29aee89666dcc559cc8e556ace59e771e",
                                     "c754824379e56af57916ff9c9e7f42837cdb6c781fd9fe040db3407acf90e63a",
                                     "c75f0bfa78730b7951e6ba1b9db639f5bb424401c9919bcaab3edf5afc3b9717",
                                     "0f46367a44216eea125fc626e4393b171553e3d283c0b8d55438a46992216434",
                                     "3bfcbd22d277e05b8439e7377611d1aab59d9f6cc4e777ce234122bda88af146",
                                     "657435336517097f80b1ff134afd277e1306ab0ee723f36e71cc5b6d9ea8a5b0",
                                     "0000000000000000000000000000000000000000000000000000000000000000",
                                     "4762ce2c162c27b1924551d5c2f1f6007d2cfcab924a7bc9b5679c84bcab6a0a"});
}

BOOST_AUTO_TEST_CASE(nil_custom_hash_applies_to_state_storage_and_ordered_roots) {
    using keccak = nil::crypto3::hashes::keccak_1600<256>;
    using policy = mpt::nil_state_trie_policy<keccak>;
    using tree = mpt::authenticated_trie<policy>;
    // Encode an unshifted SSZ leaf independently of the trie codec. The offsets
    // start after the tag, with a six-byte path header followed by the raw key.
    auto singleton = [](mpt::view key, mpt::view value) {
        const auto offset = static_cast<std::uint8_t>(14 + key.size());
        bytes leaf {0, 8, 0, 0, 0, offset, 0, 0, 0, 6, 0, 0, 0, 0, 0};
        leaf.insert(leaf.end(), key.begin(), key.end());
        leaf.insert(leaf.end(), value.begin(), value.end());
        const keccak::digest_type result = nil::crypto3::hash<keccak>(leaf);
        return result;
    };

    tree state({}, {});
    auto storage = state.with_root({});
    const auto key = slot(7), owner = slot(1);
    const bytes value(32, 5);
    storage.set(key, value);
    BOOST_CHECK(storage.root() == singleton(key, value));
    using layout = mpt::nil_smart_contract_layout;
    bytes account(layout::encoded_size);
    account[19] = 1;
    std::copy(storage.root().begin(), storage.root().end(), account.begin() + layout::storage_root_offset);
    state.set(owner, account);
    BOOST_CHECK(state.root() == singleton(owner, account));

    auto witness = state.prove(owner);
    const auto path = storage.prove(key);
    witness.insert(witness.end(), path.begin(), path.end());
    tree replay(state.root(), witness);
    BOOST_CHECK(replay.get(owner) == account);
    BOOST_CHECK(replay.with_root(storage.root()).get(key) == value);
    BOOST_CHECK_THROW(sha_trie(state.root(), witness).get(owner), std::invalid_argument);

    const std::array<bytes, 1> records {value};
    const std::array<digest, 1> children {state.root()};
    BOOST_CHECK(mpt::ordered_trie_root<policy>(records) == singleton(bytes(8), value));
    BOOST_CHECK(mpt::nil_child_blocks_root<policy>(children) == singleton(bytes {0, 1}, children.front()));
}

BOOST_AUTO_TEST_CASE(nil_left_pads_account_addresses) {
    check_account<sha_policy>("4499c97d347883cee8d154e285f461ecbd3424443f4306a2f6539827339784d7");
}

BOOST_AUTO_TEST_CASE(foreign_nodes_fail_even_when_rehashed_by_the_receiving_policy) {
    const auto key = slot(1);
    const mpt::ethereum_state_trie_policy<> policy;
    mpt::ethereum_authenticated_trie eth(policy.empty_root(), {});
    sha_trie local({}, {});
    eth.set(key, bytes {5});
    local.set(key, bytes(32));
    const auto rlp = eth.prove(key), ssz = local.prove(key);
    BOOST_REQUIRE_EQUAL(rlp.size(), 1u);
    BOOST_REQUIRE_EQUAL(ssz.size(), 1u);
    BOOST_CHECK_THROW(sha_trie(sha_policy {}.hash(rlp.front()), rlp).get(key), std::invalid_argument);
    BOOST_CHECK_THROW(mpt::ethereum_authenticated_trie(policy.hash(ssz.front()), ssz).get(key), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(ethereum_adapter_records_only_the_opened_and_rebuilt_paths) {
    mpt::digest key {}, sibling {};
    key.back() = 1;
    sibling.back() = 14;
    const mpt::bytes empty {0x80};
    const mpt::ethereum_state_trie_policy<> policy;
    mpt::ethereum_authenticated_trie native(policy.empty_root(), {});
    native.set(key, mpt::bytes {5});
    native.set(sibling, mpt::bytes {7});
    auto witness = native.prove(key);
    bbf::ethereum_keccak_claims expected;
    expected.observe_hash(empty, policy.empty_root());
    expected.observe_hash(key, policy.hash(key));
    for (const auto &node : witness)
        expected.observe_hash(node, policy.hash(node));

    // Indexing an extra leaf must not add its preimage to the public statement.
    const auto other = native.prove(sibling);
    BOOST_REQUIRE_EQUAL(other.size(), 3u);
    witness.push_back(other.back());
    bbf::ethereum_keccak_claims claims;
    bbf::ethereum_authenticated_trie adapted(native.root(), witness, claims);
    BOOST_CHECK(adapted.get(key) == native.get(key));
    native.set(key, mpt::bytes {13});
    adapted.set(key, mpt::bytes {13});
    BOOST_CHECK(adapted.root() == native.root());
    for (const auto &node : native.prove(key))
        expected.observe_hash(node, policy.hash(node));

    std::ostringstream actual_hashes, expected_hashes, equalities;
    claims.write(actual_hashes);
    expected.write(expected_hashes);
    claims.write_equalities(equalities);
    BOOST_CHECK_EQUAL(actual_hashes.str(), expected_hashes.str());
    BOOST_CHECK(equalities.str().find("0d 0d\n") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(nil_proof_drives_the_membership_shape) {
    mpt::digest key {}, sibling {};
    key.back() = 1;
    sibling.back() = 14;
    nil_trie native({}, {});
    native.set(key, mpt::bytes(32, 5));
    native.set(sibling, mpt::bytes(32, 7));
    const auto proof = native.prove(key);
    const auto shape = bbf::nil_state_path::parse(proof, key, 32);
    BOOST_REQUIRE_EQUAL(shape.nodes.size(), 3u);
    BOOST_CHECK_EQUAL(shape.nodes[0].nibbles, 63u);
    BOOST_CHECK_EQUAL(shape.nodes[1].slot, 1u);
    BOOST_CHECK_EQUAL(shape.nodes[2].nibbles, 0u);
    nil_trie sparse(native.root(), proof);
    BOOST_CHECK(sparse.get(key) == native.get(key));
}

// Reference roots from Nil d67cbbe8 using its Go MPT and SSZ encodings.
BOOST_AUTO_TEST_CASE(nil_storage_and_account_roots) {
    check_storage_roots<nil_policy>(bytes(32),
                                    {"170208816bfa8f8eb276f861a1b6c0c78c465051ecfa2b41f9c8e3b9ca22dc27",
                                     "079cb6c3f23a7b7c0d2fa05e451405443c28df0b4223b47b19f8945d83fe80ea",
                                     "1a3c9b9f611bd251077800f64f47654e681b64935731168e3b7700a630974db0",
                                     "1f34d8155c8ca41c3ffbdf91c4eacb56ed2a114aef8f7e0a776bc57cef02fedf",
                                     "21b7a470ad1c0835093eced5bc8d27d8098538a4c740c4a65959976c0cff9310",
                                     "181a53449ff128364e2c30ac42df3558a3c303ef542ce23bf11465c7f1db4fab",
                                     "0000000000000000000000000000000000000000000000000000000000000000",
                                     "2a15710bf005ef1f82c7a8cb8889ace43b5b76001c5481fe0490654459992149"});
    check_account<nil_policy>("2d941d11cf8b8ec6412dc7464303b817745117a9e5c51c9cbfd6775519b1cabb");
}

BOOST_AUTO_TEST_CASE(nil_ordered_body_and_child_block_roots) {
    check_body_roots<nil_policy>({"0000000000000000000000000000000000000000000000000000000000000000",
                                  "0000080000001600000006000000000000000000000000003132333435363738",
                                  "1f005880b291187e7f1d65ccbca7fc90427c2f07e0615a46e42692b2dd29810c",
                                  "0aa4b242fbd65b50d02855fb607fd31c5e14e0667106c346239f5281a12553c5"});
    check_child_blocks_root<nil_policy>("19fb444162982f6fd1bc66d64032fda770ed4d74fcaca62d1eaceb728c52c9f4");
}
