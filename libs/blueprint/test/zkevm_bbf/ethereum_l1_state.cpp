#define BOOST_TEST_MODULE blueprint_ethereum_l1_state

#include <boost/algorithm/hex.hpp>
#include <boost/property_tree/json_parser.hpp>
#include <boost/test/unit_test.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/ethereum_l1_state.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/ethereum_authenticated_trie.hpp>

namespace {
    using namespace nil::blueprint::bbf;
    using namespace ethereum_rlp;

    // Secure address keys start with ab1, ab2, ab3, ab4, and 4 respectively.
    // This places one unopened sibling above the extension and another below it.
    const std::array<unsigned, 5> addresses {0x1665, 0x15df, 0x032d, 0x1ea2, 0x0005};

    ethereum_l1_address address(unsigned value) {
        ethereum_l1_address out {};
        out[18] = value >> 8;
        out[19] = value & 255;
        return out;
    }

    const std::array selected {address(addresses[0]), address(addresses[1]), address(addresses[2])};
    using accounts = std::array<ethereum_l1_account_fields, 5>;

    const mpt::ethereum_state_trie_policy<> policy;

    accounts initial_state() {
        accounts out;
        const auto storage_root = policy.empty_root();
        for (auto &a : out)
            a = {0, 100000, storage_root, ethereum_empty_code_hash};
        return out;
    }

    struct trie {
        digest root;
        std::array<ethereum_account_proof, 3> paths;
    };

    trie state_trie(const accounts &values) {
        std::array<bytes, 5> leaves;
        std::vector<bytes> branch(17, encode_bytes({})), top(17, encode_bytes({}));
        for (std::size_t i = 0; i < leaves.size(); ++i) {
            const auto &a = values[i];
            const auto value = encode_list({encode_uint(a.nonce), encode_uint(a.balance), encode_bytes(a.storage_root),
                                            encode_bytes(a.code_hash)});
            const auto key = policy.hash(address(addresses[i]));
            // Removing one or three nibbles leaves an odd path. The flag 3 replaces
            // the high nibble of the first remaining byte.
            bytes suffix(key.begin() + (i == 4 ? 0 : 1), key.end());
            suffix.front() = 0x30 | (suffix.front() & 15);
            leaves[i] = encode_list({encode_bytes(suffix), encode_bytes(value)});
            if (i < 4)
                branch[i + 1] = encode_bytes(policy.hash(leaves[i]));
        }
        const auto inner = encode_list(branch);
        const auto extension = encode_list({encode_bytes(bytes {0x1b}), encode_bytes(policy.hash(inner))});
        top[4] = encode_bytes(policy.hash(leaves[4]));
        top[10] = encode_bytes(policy.hash(extension));
        const auto outer = encode_list(top);
        trie out {policy.hash(outer), {}};
        for (std::size_t i = 0; i < 3; ++i)
            out.paths[i] = {outer, extension, inner, leaves[i]};
        return out;
    }

    auto verify(const trie &a, const trie &b) {
        return authenticate_l1_transfer_state(a.root, b.root, selected, a.paths, b.paths);
    }

    bytes raw(const std::string &text) {
        bytes out;
        boost::algorithm::unhex(text, std::back_inserter(out));
        return out;
    }

    template<std::size_t N>
    std::array<std::uint8_t, N> hex_word(const std::string &text) {
        const auto data = raw(text);
        std::array<std::uint8_t, N> value;
        if (data.size() != N)
            throw std::invalid_argument("Invalid fixture field width");
        std::copy(data.begin(), data.end(), value.begin());
        return value;
    }

    void verify_fixture_paths(const std::string &name) {
        boost::property_tree::ptree json;
        boost::property_tree::read_json(std::string(TEST_DATA_DIR) + "ethereum_l1_transfer/" + name, json);
        std::array<ethereum_l1_address, 3> wanted;
        std::array<ethereum_account_proof, 3> before, after;
        const std::array roles {"sender", "recipient", "beneficiary"};
        for (std::size_t i = 0; i < roles.size(); ++i) {
            wanted[i] = hex_word<20>(json.get<std::string>(roles[i]));
            const auto &a = json.get_child(std::string("accounts.") + roles[i]);
            for (const auto &node : a.get_child("before.proof"))
                before[i].push_back(raw(node.second.data()));
            for (const auto &node : a.get_child("after.proof"))
                after[i].push_back(raw(node.second.data()));
        }
        const auto old_root = hex_word<32>(json.get<std::string>("parent_state_root"));
        const auto new_root = hex_word<32>(json.get<std::string>("state_root"));
        const auto changes = authenticate_l1_transfer_state(old_root, new_root, wanted, before, after);
        for (std::size_t i = 0; i < roles.size(); ++i) {
            const auto &expected = json.get_child(std::string("accounts.") + roles[i]);
            BOOST_CHECK(changes[i].before.balance == integer(expected.get<std::string>("before.balance")));
            BOOST_CHECK(changes[i].after.balance == integer(expected.get<std::string>("after.balance")));
            BOOST_CHECK_EQUAL(changes[i].before.nonce, expected.get<std::uint64_t>("before.nonce"));
            BOOST_CHECK_EQUAL(changes[i].after.nonce, expected.get<std::uint64_t>("after.nonce"));
        }
    }
}    // namespace

BOOST_AUTO_TEST_CASE(ethereum_execution_state_witnesses) {
    verify_fixture_paths("block.json");
    verify_fixture_paths("mainnet.json");
}

BOOST_AUTO_TEST_CASE(complete_existing_account_write_set) {
    auto old = initial_state(), updated = old;
    updated[0].nonce = 1;
    updated[0].balance -= 72;
    updated[1].balance += 30;
    updated[2].balance += 42;
    const auto a = state_trie(old), b = state_trie(updated);
    const auto changes = verify(a, b);
    for (std::size_t i = 0; i < changes.size(); ++i) {
        BOOST_CHECK(changes[i].address == selected[i]);
        BOOST_CHECK(changes[i].before.balance == old[i].balance);
        BOOST_CHECK(changes[i].after.balance == updated[i].balance);
    }
    // All three lookups remain valid under the recomputed root. Completeness
    // must independently reject an additional balance change at either depth.
    for (std::size_t unrelated : {3, 4}) {
        auto fourth_write = updated;
        fourth_write[unrelated].balance += 1;
        BOOST_CHECK_THROW(verify(a, state_trie(fourth_write)), std::invalid_argument);
    }
    auto paths = b.paths;
    std::swap(paths[0], paths[1]);
    BOOST_CHECK_THROW(authenticate_l1_transfer_state(a.root, b.root, selected, a.paths, paths), std::invalid_argument);
    auto trailing = b;
    trailing.paths[1].push_back(trailing.paths[1].back());
    BOOST_CHECK_THROW(verify(a, trailing), std::invalid_argument);
    auto corrupted = b;
    corrupted.paths[0][2].back() ^= 1;
    BOOST_CHECK_THROW(verify(a, corrupted), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(plain_transfer_cannot_change_code_storage_or_recipient_nonces) {
    const auto old = initial_state();
    const auto a = state_trie(old);
    auto updated = old;
    updated[0].storage_root.front() ^= 1;
    BOOST_CHECK_THROW(verify(a, state_trie(updated)), std::invalid_argument);
    updated = old;
    updated[1].code_hash.front() ^= 1;
    BOOST_CHECK_THROW(verify(a, state_trie(updated)), std::invalid_argument);
    const auto receiver_with_code = state_trie(updated);
    BOOST_CHECK_THROW(verify(receiver_with_code, receiver_with_code), std::invalid_argument);
    for (std::size_t i : {1, 2}) {
        updated = old;
        updated[i].nonce = 1;
        BOOST_CHECK_THROW(verify(a, state_trie(updated)), std::invalid_argument);
    }
    updated = old;
    updated[0].balance = integer(1) << 256;
    BOOST_CHECK_THROW(verify(a, state_trie(updated)), std::invalid_argument);
    updated[0].balance = 0;    // EIP-161 empty account would be deleted.
    BOOST_CHECK_THROW(verify(a, state_trie(updated)), std::invalid_argument);
    auto aliased = selected;
    aliased[2] = aliased[1];
    BOOST_CHECK_THROW(authenticate_l1_transfer_state(a.root, a.root, aliased, a.paths, a.paths), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(secure_trie_updates_match_py_trie_roots) {
    // py-trie reference roots. The second key shares three leading nibbles
    // with the first. The third insert splits their common extension.
    struct update {
        const char *key, *value, *root;
    };
    const update steps[] = {{"a", "A", "0a6a33d5a757c2a57feeaa1a357efc9531df5f91bec70619b30978f951aee29d"},
                            {"290", "B", "f34e5f9028e8d54efc8a679b94510d10cbc017d33803bedb05228b9735868d6a"},
                            {"36", "C", "4882e09a0b293d8fb84f541389e9bccf74d663c65ccb6a8a9921ee1ac6cdcb98"},
                            {"290", "D", "06ed491b4c62a30393eb016b86894813981d23a903ef584a4b79dd3b79d8d878"},
                            {"290", "", "08f8aaeed54a3c45664766592b957c0c9323ca09969bb4461a66fa2178fafe2e"},
                            {"36", "", "0a6a33d5a757c2a57feeaa1a357efc9531df5f91bec70619b30978f951aee29d"},
                            {"a", "", "56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"}};
    ethereum_keccak_claims claims;
    ethereum_authenticated_trie tree(policy.empty_root(), {}, claims);
    for (const auto &[key, value, root] : steps) {
        const std::string_view k(key), v(value);
        const bytes raw_key(k.begin(), k.end()), raw_value(v.begin(), v.end());
        tree.set(raw_key, raw_value);
        BOOST_CHECK(tree.get(raw_key) == raw_value);
        std::string actual;
        boost::algorithm::hex_lower(tree.root(), std::back_inserter(actual));
        BOOST_CHECK_EQUAL(actual, root);
    }
    const auto old = state_trie(initial_state());
    ethereum_authenticated_trie incomplete(old.root, old.paths[0], claims);
    BOOST_CHECK_THROW(incomplete.get(selected[1]), std::invalid_argument);
}
