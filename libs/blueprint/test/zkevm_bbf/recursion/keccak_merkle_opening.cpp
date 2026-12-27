#define BOOST_TEST_MODULE blueprint_settlement_merkle_opening
#include <fstream>
#include <boost/test/unit_test.hpp>
#include <nil/blueprint/zkevm_bbf/ethereum_l1_proof.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/ethereum_l1_json.hpp>
#include <nil/blueprint/zkevm_bbf/recursion/keccak_merkle_opening.hpp>
#include "../circuit_test_fixture.hpp"

BOOST_GLOBAL_FIXTURE(zkEVMGlobalFixture);

BOOST_FIXTURE_TEST_CASE(opens_a_real_settlement_fri_round_at_the_claimed_index, CircuitTestFixture) {
    using namespace nil::blueprint::bbf;
    namespace settlement = ethereum_l1_proof_detail;
    using field = settlement::field;
    using opening = zkevm_recursion::keccak_merkle_opening<field, GenerationStage::assignment>;
    using size = std::size_t;
    const auto parent = ethereum_block_identity("f0e97e1cf7a7d7935d24be7746918ce2751ea81f7cd93c939ed482ece5f5091b");
    const auto child = ethereum_block_identity("2030f0f12bfc64e7b50e381089b9902f9ccbfebae659dfaf0cbe020f09fd0dc3");
    std::ifstream file(std::string(TEST_DATA_DIR) + "ethereum_l1_transfer/mainnet.json");
    auto block = read_ethereum_l1_block(file);
    auto bytes = prove_ethereum_l1_block(block, parent, child, 1);
    BOOST_REQUIRE(verify_ethereum_l1_block(block, parent, child, 1, bytes));
    settlement::encoded_proof packed;
    auto it = bytes.begin();
    BOOST_REQUIRE(packed.read(it, bytes.size()) == nil::marshalling::status_type::success);
    auto p = settlement::wire::make_placeholder_proof<settlement::endian, settlement::proof>(packed);
    const auto &fri = p.eval_proof.eval_proof.fri_proof;
    const auto &query = fri.query_proofs.front();
    const auto round = query.round_proofs.size() - 1;
    BOOST_REQUIRE_GT(round, 0u);
    const auto &path = query.round_proofs[round].p;
    const auto &y = query.round_proofs[round - 1].y;
    BOOST_REQUIRE_EQUAL(y.size(), 1u);
    using fri_type = settlement::lpc::fri_type;
    nil::crypto3::zk::algorithms::detail::fri_field_element_consumer<fri_type> leaf(2);
    for (const auto &value : y[0])
        leaf.consume(value);
    BOOST_REQUIRE(path.validate(leaf));
    opening::input_type in;
    in.leaf.assign(leaf.begin(), leaf.end());
    std::copy(fri.fri_roots.at(round).begin(), fri.fri_roots.at(round).end(), in.root.begin());
    in.index = path.leaf_index();
    for (const auto &level : path.path()) {
        auto &sibling = in.siblings.emplace_back();
        std::copy(level[0].hash().begin(), level[0].hash().end(), sibling.begin());
    }
    BOOST_REQUIRE(!in.siblings.empty());
    circuit_builder<field, zkevm_recursion::keccak_merkle_opening, size, size> builder(leaf.size(), in.siblings.size());
    auto [assignment, component, desc] = builder.assign(in);
    BOOST_REQUIRE(builder.is_satisfied(assignment, {.thread_pool_size = 2}));
    proof_public_input<field> public_input(1);
    auto &column = public_input.front();
    column = in.leaf;
    column.insert(column.end(), in.root.begin(), in.root.end());
    column.push_back(in.index);
    if (generate_proof) {
        auto other_index = public_input;
        other_index[0].back() = path.leaf_index() ^ 1;
        BOOST_REQUIRE(
            check_proof<field>(builder.get_circuit(), assignment, desc, {{public_input, true}, {other_index, false}}));
    }
    for (const auto row : {size(0), leaf.size(), column.size() - 1}) {
        auto &entry = assignment.public_input(0, row);
        entry += 1;
        BOOST_CHECK(!builder.is_satisfied(assignment, {.thread_pool_size = 2}));
        entry -= 1;
    }
    in.siblings.front()[0] += 1;
    const auto [wrong_path, wrong_component, wrong_desc] = builder.assign(in);
    BOOST_CHECK(!builder.is_satisfied(wrong_path, {.thread_pool_size = 2}));

    // The fold verifier consumes field elements. The typed opening serializes
    // the same pair inside the circuit and checks it against the native root.
    in.siblings.front()[0] -= 1;
    using typed = zkevm_recursion::settlement_fri_pair_opening<field, GenerationStage::assignment>;
    typed::input_type claim {y[0], in.root, in.index, in.siblings};
    circuit_builder<field, zkevm_recursion::settlement_fri_pair_opening, size> typed_builder(in.siblings.size());
    auto [values, typed_component, typed_desc] = typed_builder.assign(claim);
    BOOST_REQUIRE(typed_builder.is_satisfied(values, {.thread_pool_size = 2}));
    proof_public_input<field> fields(1);
    fields[0].assign(claim.evaluations.begin(), claim.evaluations.end());
    fields[0].insert(fields[0].end(), claim.root.begin(), claim.root.end());
    fields[0].push_back(claim.index);
    if (generate_proof) {
        auto wrong = fields;
        wrong[0][0] += 1;
        BOOST_REQUIRE(
            check_proof<field>(typed_builder.get_circuit(), values, typed_desc, {{fields, true}, {wrong, false}}));
    }
    std::swap(claim.evaluations[0], claim.evaluations[1]);
    auto [swapped, ignored, swapped_desc] = typed_builder.assign(claim);
    BOOST_CHECK(!typed_builder.is_satisfied(swapped, {.thread_pool_size = 2}));
}
