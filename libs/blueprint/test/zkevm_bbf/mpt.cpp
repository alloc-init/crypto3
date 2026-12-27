//---------------------------------------------------------------------------//
// Copyright (c) 2025 Alexey Yashunsky <a.yashunsky@nil.foundation>
// Copyright (c) 2025 Amirhossein Khajehpour <a.khajepour@nil.foundation>
//
// MIT License
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.
//---------------------------------------------------------------------------//

#define BOOST_TEST_MODULE blueprint_plonk_mpt_test

#include <boost/test/unit_test.hpp>
#include <boost/property_tree/ptree.hpp>

#include <nil/crypto3/algebra/curves/pallas.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/pallas.hpp>
#include <nil/crypto3/algebra/curves/vesta.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/vesta.hpp>
#include <nil/crypto3/algebra/curves/alt_bn128.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/alt_bn128.hpp>
#include <nil/crypto3/algebra/random_element.hpp>

#include <nil/crypto3/hash/algorithm/hash.hpp>
#include <nil/crypto3/hash/sha2.hpp>
#include <nil/crypto3/hash/keccak.hpp>

#include <nil/crypto3/zk/snark/arithmetization/plonk/params.hpp>

#include <nil/blueprint/blueprint/plonk/circuit.hpp>
#include <nil/blueprint/blueprint/plonk/assignment.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/ethereum_authenticated_trie.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/ethereum_l1_json.hpp>
#include <nil/blueprint/zkevm_bbf/mpt_leaf.hpp>
#include <nil/blueprint/zkevm_bbf/mpt_dynamic.hpp>

#include <unordered_map>
#include "./circuit_test_fixture.hpp"

using namespace nil::crypto3;
using namespace nil::blueprint;
using namespace nil::blueprint::bbf;

class zkEVMMPTTestFixture : public CircuitTestFixture {
public:
    boost::property_tree::ptree load_json_input(std::string path) {
        std::ifstream ss;
        std::cout << "Open file " << std::string(TEST_DATA_DIR) + path << std::endl;
        ss.open(std::string(TEST_DATA_DIR) + path);
        if (!ss.is_open()) {
            std::cout << "Cannot open file " << std::string(TEST_DATA_DIR) + path << std::endl;
            exit(1);
        }
        boost::property_tree::ptree pt;
        boost::property_tree::read_json(ss, pt);
        ss.close();

        return pt;
    }

    std::vector<zkevm_word_type> string_to_zkevm_word(std::string raw) {
        std::vector<zkevm_word_type> result;
        if (raw.length() % 2 == 1) {
            std::string highest_byte(1, raw[0]);
            result.push_back(zkevm_word_from_string(highest_byte));
            raw = raw.substr(1, raw.length() - 1);
        }
        for (unsigned j = 0; j < raw.length(); j += 2)
            result.push_back(zkevm_word_from_string(raw.substr(j, 2)));
        return result;
    }

    mpt_node read_node_from_list(boost::property_tree::ptree raw) {
        mpt_node node;
        node.hash = zkevm_word_from_string(raw.get_child("hash").data());
        for (const auto &w : raw.get_child("inners")) {
            std::string value = w.second.data();
            node.value.push_back(zkevm_word_from_string(value));
            node.len.push_back(value.length());
        }
        return node;
    }

    template<typename field_type>
    typename mpt_dynamic<field_type, GenerationStage::assignment>::input_type
        read_mpt_input(const std::string &data_source) {
        boost::property_tree::ptree src_data = load_json_input(data_source);

        auto root = zkevm_word_from_string(src_data.get_child("root").data());

        mpt_nodes_vector nodes;

        boost::property_tree::ptree _nodes = src_data.get_child("nodes");

        for (const auto &v : _nodes) {
            boost::property_tree::ptree raw = v.second;
            mpt_node node = read_node_from_list(raw);
            if (node.value.size() == 17)
                node.type = branch;
            else {
                char control_nibble = raw.get_child("inners").begin()->second.data()[0];
                if (control_nibble == '2' || control_nibble == '3')
                    node.type = leaf;
                else if (control_nibble == '0' || control_nibble == '1')
                    node.type = extension;
                else {
                }
                // throw
            }
            nodes.push_back(node);
        }

        return {7, std::move(nodes), root, {}};
    }

    template<typename field_type>
    void test_zkevm_mpt(const std::string &data_source) {
        const auto input = read_mpt_input<field_type>(data_source);
        // One Keccak table row per node plus a padding row, even for multi-block RLP messages.
        const auto capacity = std::max<std::size_t>(8, input.nodes_vector.size() + 1);
        BOOST_TEST_CONTEXT(data_source) {
            BOOST_CHECK((test_bbf_component<field_type, mpt_dynamic>("mpt_dynamic", {}, input, capacity)));
        }
    }

    mpt_query leaf_query(const boost::property_tree::ptree &query) {
        leaf_node_data leaf {string_to_zkevm_word(query.get<std::string>("original_key")), {}};
        const auto &fields = query.get_child("node");
        BOOST_REQUIRE_EQUAL(fields.size(), 2u);
        leaf.data[0] = string_to_zkevm_word(fields.front().second.data());
        leaf.data[1] = string_to_zkevm_word(fields.back().second.data());
        return {query.get<std::size_t>("offset"), query.get<std::size_t>("selector", 0), std::move(leaf)};
    }

    template<typename field_type>
    void test_zkevm_mpt_leaf(const boost::property_tree::ptree &queries, mpt_type type, std::size_t capacity) {
        typename mpt_leaf_node<field_type, GenerationStage::assignment>::input_type input;
        input.rlc_challenge = 68;
        for (const auto &row : queries)
            input.queries.push_back(leaf_query(row.second));
        BOOST_CHECK((test_bbf_component<field_type, mpt_leaf_node>("mpt_leaf_node", {}, input, capacity, type)));
    }
};

BOOST_GLOBAL_FIXTURE(zkEVMGlobalFixture);

BOOST_FIXTURE_TEST_SUITE(zkevm_bbf_mpt_leaf, zkEVMMPTTestFixture)
using field_type = nil::crypto3::algebra::curves::alt_bn128_254::scalar_field_type;
BOOST_AUTO_TEST_CASE(root_is_public) {
    circuit_builder<field_type, mpt_dynamic, std::size_t> builder(50);
    const auto input = read_mpt_input<field_type>("mpt_storage_path_0.json");
    auto [assignment, component, description] = builder.assign(input);
    BOOST_REQUIRE(builder.is_satisfied(assignment, {.thread_pool_size = 2}));

    assignment.public_input(0, 1) += 1;
    BOOST_CHECK(!builder.is_satisfied(assignment, {.thread_pool_size = 2}));
}

BOOST_AUTO_TEST_CASE(extension_rlp_lengths) {
    // Each digest is Keccak-256 of the canonical RLP [compact path, 32-byte child reference].
    // The 20-, 21-, and 22-byte keys give list payloads of exactly 54, 55, and 56 bytes.
    const struct {
        std::size_t key_bytes;
        const char *root;
    } vectors[] = {{1, "24a6e827cfd74117cffa6773b3024e074439b3697f24ee740c168c20b9ecdd63"},
                   {12, "c99ae51d23d2645c5e66ff98472d677b129c364b63c009c21be89ab9d73a8423"},
                   {20, "a58bb6b4ea1a4ae33b33974657f18ee9d21a7609f2de114f0553ba5307d18410"},
                   {21, "19871946394e7650c5430e8a1b99d054c3e640d597e9b701772abc5a9b0871b1"},
                   {22, "5bd9ef3a2a74107dead6c87d42bdc02b06b68b9cb9a5f6cb2e7609c2faeb006c"},
                   {28, "da7e774731d8329619dd416c1523b99c40fe72b251b74981164f7a49170eebe5"},
                   {32, "fda91a4ede2fecaa1f39bdb862b4d01cd37b1762b6aaeaccf5e1f7ccf955fd05"}};
    const std::string path = "120102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    const auto child = zkevm_word_from_string("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    circuit_builder<field_type, mpt_dynamic, std::size_t> builder(8);
    for (const auto &[key_bytes, digest] : vectors) {
        BOOST_TEST_CONTEXT("extension key of " << key_bytes << " bytes") {
            const auto root = zkevm_word_from_string(digest);
            const auto key = zkevm_word_from_string(path.substr(0, 2 * key_bytes));
            mpt_dynamic<field_type, GenerationStage::assignment>::input_type input {7, {}, root, {}};
            input.nodes_vector.push_back({extension, {key, child}, {2 * key_bytes, 64}, root});
            auto [assignment, component, description] = builder.assign(input);
            BOOST_CHECK(builder.is_satisfied(assignment, {.thread_pool_size = 2}));
        }
    }
}
BOOST_AUTO_TEST_CASE(one_mpt_path) {
    for (unsigned i = 0; i < 4; ++i)
        test_zkevm_mpt<field_type>("mpt_storage_path_" + std::to_string(i) + ".json");
    test_zkevm_mpt<field_type>("mpt_storage_two_leaves_batch_0.json");
    test_zkevm_mpt<field_type>("mpt_account_no_leaf_batch_0.json");
    for (unsigned i = 0; i < 10; ++i)
        test_zkevm_mpt<field_type>("mpt_extension_" + std::to_string(i) + ".json");
    test_zkevm_mpt<field_type>("mpt_extension_batch.json");
    test_zkevm_mpt<field_type>("mpt_extension_long_0.json");
    test_zkevm_mpt<field_type>("mpt_extension_long_1.json");
    test_zkevm_mpt<field_type>("mpt_account_batch_no_leaf_22140742.json");
}
BOOST_AUTO_TEST_CASE(mpt_leafs) {
    test_zkevm_mpt_leaf<field_type>(load_json_input("mpt_leaf_storage.json"), mpt_type::storage_trie, 20);
    test_zkevm_mpt_leaf<field_type>(load_json_input("mpt_leaf_account.json"), mpt_type::account_trie, 20);
    test_zkevm_mpt_leaf<field_type>(load_json_input("mpt_leaf_account_22140743.json"), mpt_type::account_trie, 1200);
}

BOOST_AUTO_TEST_CASE(mainnet_account_openings_22140742) {
    // All nonempty references in this account witness are hashes. Reconstruct
    // canonical RLP and authenticate each leaf against the shared block root.
    const auto paths = load_json_input("mpt_account_batch_no_leaf_22140742.json");
    const auto queries = load_json_input("mpt_leaf_account_22140742.json");
    auto encode = [](const boost::property_tree::ptree &fields) {
        std::vector<mpt::bytes> items;
        for (const auto &field : fields)
            items.push_back(ethereum_rlp::encode_bytes(ethereum_hex_bytes(field.second.data())));
        return ethereum_rlp::encode_list(items);
    };
    ethereum_authenticated_trie::proof_type witness;
    for (const auto &row : paths.get_child("nodes")) {
        const auto &raw = witness.emplace_back(encode(row.second.get_child("inners")));
        BOOST_REQUIRE(mpt::ethereum_state_trie_policy<> {}.witness_hash(raw) ==
                      ethereum_block_identity(row.second.get<std::string>("hash")));
    }
    for (const auto &row : queries)
        witness.push_back(encode(row.second.get_child("node")));

    ethereum_keccak_claims claims;
    const auto root = ethereum_block_identity(paths.get<std::string>("root"));
    const ethereum_authenticated_trie trie(root, witness, claims);
    boost::property_tree::ptree present;
    std::vector<mpt_query> absent;
    for (const auto &row : queries) {
        const auto &fields = row.second.get_child("node");
        const auto address = row.second.get<std::string>("original_key");
        ethereum_authenticated_trie::proof_type visited;
        const auto value = trie.get(ethereum_hex_bytes(address), &visited);
        BOOST_REQUIRE(!visited.empty());
        BOOST_REQUIRE(visited.back() == encode(fields));
        // Three addresses each have two queries ending at a neighboring leaf.
        const bool missing = address == "4271b4df4e7e57230c25584bd4a49cc06234da1e" ||
                             address == "301cd0fedeb6b0bac56f4a65378f5980192dee99" ||
                             address == "f4304c48fb432ff7a577cd1dde7ba031db144b72";
        if (missing) {
            BOOST_REQUIRE(value.empty());
            absent.push_back(leaf_query(row.second));
        } else {
            BOOST_REQUIRE(value == ethereum_hex_bytes(fields.back().second.data()));
            present.push_back(row);
        }
    }

    BOOST_REQUIRE_EQUAL(present.size(), 1059u);
    BOOST_REQUIRE_EQUAL(absent.size(), 6u);
    test_zkevm_mpt_leaf<field_type>(present, mpt_type::account_trie, 1200);

    // Check rejection independently, so a single divergent key cannot mask the others.
    circuit_builder<field_type, mpt_leaf_node, std::size_t, mpt_type> builder(1, mpt_type::account_trie);
    for (const auto &query : absent) {
        mpt_leaf_node<field_type, GenerationStage::assignment>::input_type input {{query}, 68};
        auto [assignment, component, desc] = builder.assign(input);
        BOOST_CHECK(!builder.is_satisfied(assignment, {.thread_pool_size = 2}));
    }
}
BOOST_AUTO_TEST_SUITE_END()
