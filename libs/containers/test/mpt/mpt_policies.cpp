#define BOOST_TEST_MODULE crypto3_containers_mpt_policies

#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <vector>

#include <boost/test/unit_test.hpp>

#include <nil/crypto3/container/mpt/trie.hpp>
#include <nil/crypto3/hash/algorithm/hash.hpp>
#include <nil/crypto3/hash/sha2.hpp>
#include <nil/crypto3/hash/sha3.hpp>

namespace {
    namespace mpt = nil::crypto3::containers::mpt;
    using mpt::bytes;
    using mpt::digest;
    using mpt::view;
    using children = std::array<bytes, 16>;
    using sha256 = nil::crypto3::hashes::sha2<256>;
    using sha3 = nil::crypto3::hashes::sha3<256>;
    constexpr std::size_t max_node_bytes = 1 + 16 * (1 + mpt::inline_limit);

    // A tag precedes a length-prefixed nibble path and payload or sixteen
    // length-prefixed child references. Each length occupies one byte.
    template<mpt::TrieHash Hash, typename Observer = mpt::native_trie_observer>
    struct test_policy : mpt::trie_policy<Hash, max_node_bytes, Observer> {
        using mpt::trie_policy<Hash, max_node_bytes, Observer>::trie_policy;
        using byte_type = std::uint8_t;
        static constexpr auto missing_node = "Missing witness node";

        static bytes key(view raw) {
            if (raw.size() != 2)
                throw std::invalid_argument("Expected a two-byte key");
            return mpt::nibbles(raw);
        }

        // Deliberately reverse index order so sorting cannot silently reorder the values.
        static bytes ordered_key(std::size_t index) {
            if (index > 255)
                throw std::invalid_argument("Index out of range");
            return {0x46, static_cast<byte_type>(255 - index)};
        }

        static digest empty_root() {
            return {};
        }

        digest ordered_root(view encoded) const {
            return this->hash(encoded);
        }

        static bytes short_node(view path, view payload, bool leaf) {
            bytes result {static_cast<byte_type>(leaf ? 1 : 2), static_cast<byte_type>(path.size())};
            result.insert(result.end(), path.begin(), path.end());
            result.insert(result.end(), payload.begin(), payload.end());
            return result;
        }

        static bytes branch(const children &refs) {
            bytes result {3};
            for (const auto &ref : refs) {
                result.push_back(static_cast<byte_type>(ref.size()));
                result.insert(result.end(), ref.begin(), ref.end());
            }
            return result;
        }

        static constexpr auto ordered_short_node = short_node;
        static constexpr auto ordered_branch = branch;

        static mpt::node decode(view raw) {
            if (raw.empty())
                throw std::invalid_argument("Empty node");
            const auto tag = raw.front();
            raw = raw.subspan(1);
            auto take = [&]() {
                if (raw.empty() || raw.front() >= raw.size())
                    throw std::invalid_argument("Truncated node");
                auto data = raw.subspan(1, raw.front());
                raw = raw.subspan(1 + data.size());
                return bytes(data.begin(), data.end());
            };
            mpt::node result;
            if (tag == 1 || tag == 2) {
                result.type = tag == 1 ? mpt::node_kind::leaf : mpt::node_kind::extension;
                result.path = take();
                result.payload.assign(raw.begin(), raw.end());
            } else if (tag == 3) {
                result.type = mpt::node_kind::branch;
                for (auto &ref : result.children)
                    ref = take();
                if (!raw.empty())
                    throw std::invalid_argument("Trailing branch bytes");
            } else {
                throw std::invalid_argument("Unknown node tag");
            }
            return result;
        }
    };

    using policy = test_policy<sha256>;
    using trie = mpt::authenticated_trie<policy>;
    static_assert(mpt::TrieHash<sha256> && !mpt::TrieHash<nil::crypto3::hashes::sha2<512>>);
    static_assert(mpt::StateTriePolicy<policy> && mpt::OrderedTriePolicy<policy>);
    static_assert(!mpt::StateTriePolicy<mpt::native_trie_observer>);
    static_assert(!mpt::OrderedTriePolicy<mpt::native_trie_observer>);
    static_assert(std::same_as<trie::hash_type, sha256> && std::same_as<trie::policy_type, policy>);

    const bytes a {0x12, 0x34}, b {0x12, 0x35}, c {0x12, 0x46};

    struct recorder : mpt::native_trie_observer {
        std::vector<bytes> hashed;

        void observe_hash(view raw, const digest &) {
            hashed.emplace_back(raw.begin(), raw.end());
        }
    };
    using observed_policy = test_policy<sha256, recorder &>;
}    // namespace

BOOST_AUTO_TEST_CASE(sparse_updates_and_branch_collapse) {
    trie full(policy::empty_root(), {});
    const bytes first(40, 1), second(40, 2), changed(40, 3);
    full.set(a, first);
    full.set(b, second);
    const auto pair = full.root();
    auto path = full.prove(a);
    BOOST_REQUIRE_EQUAL(path.size(), 3u);
    trie sparse(pair, path);
    BOOST_CHECK(sparse.get(a) == first);
    BOOST_CHECK_THROW(sparse.get(b), std::invalid_argument);
    BOOST_CHECK(sparse.get(bytes {0x12, 0x37}).empty());

    // A membership proof lacks the sibling needed to collapse a two-child branch.
    BOOST_CHECK_THROW(sparse.set(a, {}), std::invalid_argument);
    BOOST_CHECK(sparse.root() == pair);
    path.back().back() ^= 1;
    BOOST_CHECK_THROW(trie(pair, path).get(a), std::invalid_argument);
    path.pop_back();
    BOOST_CHECK_THROW(trie(pair, path).get(a), std::invalid_argument);

    sparse.set(a, changed);
    full.set(a, changed);
    BOOST_CHECK(sparse.root() == full.root());
    BOOST_CHECK(full.get(a) == changed);
    BOOST_CHECK(full.with_root(pair).get(a) == first);

    // A divergent extension proves absence and can be split without opening its subtree.
    const auto before = full.root();
    auto absence = full.prove(c);
    BOOST_REQUIRE_EQUAL(absence.size(), 1u);
    trie insertion(before, absence);
    BOOST_CHECK(insertion.get(c).empty());
    insertion.set(c, bytes {0});
    full.set(c, bytes {0});
    BOOST_CHECK(insertion.root() == full.root());
    BOOST_CHECK(full.get(c) == bytes {0});
    full.set(c, {});
    BOOST_CHECK(full.root() == before);

    auto witnesses = full.prove(a);
    const auto sibling = full.prove(b);
    BOOST_REQUIRE_EQUAL(sibling.size(), 3u);
    witnesses.push_back(sibling.back());
    trie deletion(before, witnesses);
    deletion.set(a, {});
    full.set(a, {});
    BOOST_CHECK(deletion.root() == full.root());
    BOOST_CHECK(deletion.get(b) == second);
    BOOST_CHECK_EQUAL(deletion.prove(b).size(), 1u);
    deletion.set(b, {});
    BOOST_CHECK(deletion.root() == policy::empty_root());
    BOOST_CHECK(deletion.prove(b).empty());
}

BOOST_AUTO_TEST_CASE(inline_and_hashed_children) {
    trie tree(policy::empty_root(), {});
    tree.set(b, bytes(5, 2));
    // First cross the boundary for the branch, then for a leaf.
    for (std::size_t depth : {1u, 2u}) {
        const std::size_t size = depth == 1 ? 5 : 29;
        const bytes small(size, 1), large(size + 1, 1);
        tree.set(a, small);
        const auto previous = tree.root();
        auto path = tree.prove(a);
        BOOST_REQUIRE_EQUAL(path.size(), 3u);
        BOOST_CHECK_EQUAL(path[depth].size(), mpt::inline_limit - 1);
        path.resize(depth);
        BOOST_CHECK(trie(previous, path).get(a) == small);
        tree.set(a, large);
        path = tree.prove(a);
        BOOST_REQUIRE_EQUAL(path.size(), 3u);
        BOOST_CHECK_EQUAL(path[depth].size(), mpt::inline_limit);
        BOOST_CHECK(trie(tree.root(), path).get(a) == large);
        path.resize(depth);
        BOOST_CHECK_THROW(trie(tree.root(), path).get(a), std::invalid_argument);
        tree.set(a, small);
        BOOST_CHECK(tree.root() == previous);
    }
}

BOOST_AUTO_TEST_CASE(reject_invalid_witnesses) {
    const policy codec;
    BOOST_CHECK_THROW(trie({}, {bytes {}}), std::invalid_argument);
    BOOST_CHECK_THROW(trie({}, {bytes(max_node_bytes + 1)}), std::invalid_argument);
    BOOST_CHECK_THROW(trie({}, {}).get(bytes {1}), std::invalid_argument);

    const auto leaf = codec.short_node(bytes {2, 3, 4}, bytes {7}, true);
    children refs {};
    refs[1] = leaf;
    for (const auto &bad :
         {bytes {0xff}, bytes {1, 5, 1}, leaf, codec.branch(refs), codec.short_node(bytes {1}, leaf, false)}) {
        BOOST_CHECK_THROW(trie(codec.hash(bad), {bad}).get(a), std::invalid_argument);
    }
    // A short child must be embedded, even if its hash and preimage agree.
    const auto hash = codec.hash(leaf);
    refs[1].assign(hash.begin(), hash.end());
    refs[2] = leaf;
    const auto branch = codec.branch(refs);
    BOOST_CHECK_THROW(trie(codec.hash(branch), {branch, leaf}).get(a), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(explicit_hash_and_root_policies) {
    const std::vector<bytes> records {bytes {7, 8}};
    const auto key = policy::ordered_key(0);
    const auto encoded = policy::short_node(policy::key(key), records.front(), true);
    const digest expected = nil::crypto3::hash<sha3>(encoded);
    using other = test_policy<sha3>;
    using other_trie = mpt::authenticated_trie<other>;
    other_trie tree(other::empty_root(), {});
    tree.set(key, records.front());
    BOOST_CHECK(tree.root() == expected);
    BOOST_CHECK(mpt::ordered_trie_root<other>(records) == expected);
    BOOST_CHECK(other_trie(expected, {encoded}).get(key) == records.front());
    BOOST_CHECK_THROW(trie(expected, {encoded}).get(key), std::invalid_argument);
    BOOST_CHECK(mpt::ordered_trie_root<policy>(records) != expected);

    struct tagged_root : other {
        digest ordered_root(view node) const {
            bytes tagged {42};
            tagged.insert(tagged.end(), node.begin(), node.end());
            return hash(tagged);
        }
    };
    BOOST_CHECK(mpt::ordered_trie_root<tagged_root>(records) == tagged_root {}.ordered_root(encoded));
}

BOOST_AUTO_TEST_CASE(ordered_roots_preserve_record_indices_and_hash_order) {
    BOOST_CHECK(mpt::ordered_trie_root<policy>({}) == policy::empty_root());
    const std::vector<bytes> records {bytes(40, 1), bytes(40, 2), bytes(40, 3)};
    recorder observed;
    const observed_policy codec {observed};
    const auto root = mpt::ordered_trie_root(records, codec);
    trie tree(policy::empty_root(), {});
    for (std::size_t i = 0; i < records.size(); ++i)
        tree.set(policy::ordered_key(i), records[i]);
    BOOST_CHECK(root == tree.root());

    // The sorted traversal visits records 2, 1, 0, then the branch and its extension.
    const auto path = tree.prove(policy::ordered_key(0));
    BOOST_REQUIRE_EQUAL(path.size(), 3u);
    const std::vector<bytes> expected {policy::short_node({}, records[2], true),
                                       policy::short_node({}, records[1], true),
                                       policy::short_node({}, records[0], true), path[1], path[0]};
    BOOST_CHECK(observed.hashed == expected);

    // Supply the witness leaves first. Only the nodes visited during lookup are observed.
    observed.hashed.clear();
    mpt::authenticated_trie<observed_policy> replay(root, expected, codec);
    BOOST_CHECK(observed.hashed.empty());
    BOOST_CHECK(replay.get(policy::ordered_key(0)) == records.front());
    BOOST_CHECK(observed.hashed == path);
}

BOOST_AUTO_TEST_CASE(reject_duplicate_and_prefix_keys_before_hashing) {
    const std::vector<bytes> records {bytes(40, 1), bytes(40, 2), bytes(40, 3)};
    recorder observed;
    const observed_policy codec {observed};
    mpt::ordered_nodes<observed_policy> nodes {records, codec};
    for (const auto &invalid : {a, bytes {0x12}, bytes {}}) {
        const std::array keys {b, invalid, a};
        BOOST_CHECK_THROW(
            mpt::ordered_root(keys.size(), [&](auto i) { return keys[i]; }, nodes), std::invalid_argument);
    }
    BOOST_CHECK(observed.hashed.empty());
}
