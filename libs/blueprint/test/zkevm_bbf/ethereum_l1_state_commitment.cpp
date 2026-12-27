#define BOOST_TEST_MODULE blueprint_ethereum_l1_state_commitment

#include <fstream>
#include <boost/test/unit_test.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/babybear.hpp>
#include <nil/crypto3/algebra/fields/babybear/base_field.hpp>
#include <nil/blueprint/bbf/circuit_builder.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/ethereum_l1_json.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/circuits/ethereum_l1_three_account_state.hpp>
#include "circuit_test_fixture.hpp"

namespace {
    using namespace nil::blueprint::bbf;
    using namespace zkevm_small_field;
    using field = nil::crypto3::algebra::fields::babybear;
    using proof_field = nil::crypto3::algebra::fields::babybear_fp4;
    using builder = circuit_builder<field, ethereum_l1_three_account_state, ethereum_three_account_shape>;
}    // namespace

BOOST_GLOBAL_FIXTURE(zkEVMGlobalFixture);
BOOST_FIXTURE_TEST_SUITE(ethereum_state, CircuitTestFixture)
BOOST_AUTO_TEST_CASE(three_account_paris_state_roots) {
    std::ifstream input(std::string(TEST_DATA_DIR) + "ethereum_l1_transfer/block.json");
    const auto bundle = read_ethereum_l1_block(input);
    const auto parent = ethereum_block_identity("e5a54fe24ddad72a6e68c945119a1cd6e078854caf04f98c1f6089b881b78e2c");
    const auto child = ethereum_block_identity("ef6776d2c9d1ab25b38248efc162fa5e1e48ff7c13a0f88eb9f23c83a6b04ca8");
    const auto [tx, accounts] = authenticate_ethereum_l1_block_state(bundle, parent, child, 1);
    const auto &pre = tx.parent_state_root, &post = tx.state_root;
    auto [shape, data] = ethereum_three_account_inputs<field>(pre, post, accounts);
    builder b(shape);
    {
        auto wrong = data;
        wrong.accounts[1][1][5] += 1;    // canonical numeric byte, same recipient and claimed root
        auto [bad, component, desc] = b.assign(wrong);
        BOOST_CHECK(!b.is_satisfied(bad, {.thread_pool_size = 2}));
    }
    auto [assignment, component, desc] = b.assign(data);
    BOOST_REQUIRE(b.is_satisfied(assignment, {.thread_pool_size = 2}));
    if (generate_proof) {
        auto expected = ethereum_three_account_inputs<proof_field>(pre, post, accounts).second;
        proof_public_input<proof_field> pi(1);
        expected.visit([&](auto &v) { pi[0].push_back(v); });
        auto altered_root = pi, altered_account = pi, altered_address = pi;
        altered_root[0][47] += 1;
        altered_address[0][80] += 1;
        altered_account[0][130] += 1;
        BOOST_REQUIRE(check_proof<proof_field>(
            b.get_circuit(), assignment, desc,
            {{pi, true}, {altered_root, false}, {altered_address, false}, {altered_account, false}}));
    }
}
BOOST_AUTO_TEST_SUITE_END()
