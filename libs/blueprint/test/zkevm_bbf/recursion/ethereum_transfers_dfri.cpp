#define BOOST_TEST_MODULE blueprint_ethereum_transfers_dfri

#include <boost/test/unit_test.hpp>
#include <nil/blueprint/zkevm_bbf/ethereum_l1_transfers_dfri.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/ethereum_l1_json.hpp>

namespace {
    using namespace nil::blueprint::bbf;
    namespace protocol = ethereum_transfer_dfri_detail;

    ethereum_l1_transfers_data fixture(const std::string &name) {
        boost::property_tree::ptree json;
        boost::property_tree::read_json(std::string(TEST_DATA_DIR) + "ethereum_l1_transfer/" + name + ".json", json);
        ethereum_l1_transfers_data data;
        data.parent_header = ethereum_hex_bytes(json.get<std::string>("parent_header"));
        data.block = ethereum_hex_bytes(json.get<std::string>("block"));
        for (const auto &row : json.get_child("receipts"))
            data.receipts.push_back(ethereum_hex_bytes(row.second.data()));
        for (const auto &row : json.get_child("parent_nodes"))
            data.parent_nodes.push_back(ethereum_hex_bytes(row.second.data()));
        return data;
    }
}    // namespace

BOOST_AUTO_TEST_CASE(ordered_settlements_share_one_native_fri_proof) {
    auto data = fixture("transfers");
    const auto parent = ethereum_block_identity("e5a54fe24ddad72a6e68c945119a1cd6e078854caf04f98c1f6089b881b78e2c");
    const auto child = ethereum_block_identity("a1117916cbd65b5c3e0bb025dde8621a39fe9c0837731177daebc89e28ecb26f");
    auto p = prove_ethereum_l1_transfers_dfri(data, parent, child, 1, 4);
    BOOST_REQUIRE_EQUAL(p.partial_proofs.size(), 4u);
    BOOST_REQUIRE_EQUAL(p.aggregated_proof.initial_proofs_per_prover.size(), 4u);
    BOOST_REQUIRE_EQUAL(p.aggregated_proof.fri_proof.fri_round_proof.round_proofs.size(), 64u);
    auto verify = [&]() { return verify_ethereum_l1_transfers_dfri(data, parent, child, 1, 4, p); };
    BOOST_REQUIRE(verify());
    const auto other_data = fixture("calldata_transfers");
    const auto other_id = ethereum_block_identity("e428f905f8b8a18cb0fbae6c5787bc73d874210cea10d65a9bfe33d1b96e19cc");
    auto other = prove_ethereum_l1_transfers_dfri(other_data, parent, other_id, 1, 3);
    BOOST_REQUIRE(verify_ethereum_l1_transfers_dfri(other_data, parent, other_id, 1, 3, other));
    std::swap(p.partial_proofs[1], other.partial_proofs[1]);
    std::swap(p.aggregated_proof.initial_proofs_per_prover[1], other.aggregated_proof.initial_proofs_per_prover[1]);
    BOOST_CHECK(!verify());
    std::swap(p.partial_proofs[1], other.partial_proofs[1]);
    std::swap(p.aggregated_proof.initial_proofs_per_prover[1], other.aggregated_proof.initial_proofs_per_prover[1]);
    BOOST_CHECK(!verify_ethereum_l1_transfers_dfri(data, child, parent, 1, 4, p));
    BOOST_CHECK(!verify_ethereum_l1_transfers_dfri(data, parent, child, 1, 3, p));
    std::swap(p.partial_proofs[0], p.partial_proofs[1]);
    std::swap(p.aggregated_proof.initial_proofs_per_prover[0], p.aggregated_proof.initial_proofs_per_prover[1]);
    BOOST_CHECK(!verify());
    std::swap(p.partial_proofs[0], p.partial_proofs[1]);
    std::swap(p.aggregated_proof.initial_proofs_per_prover[0], p.aggregated_proof.initial_proofs_per_prover[1]);
    std::swap(data.receipts[0], data.receipts[1]);
    BOOST_CHECK(!verify());
    std::swap(data.receipts[0], data.receipts[1]);
    auto &z = p.aggregated_proof.initial_proofs_per_prover[0].z;
    const auto original = z.get(1, 0, 0);
    z.set(1, 0, 0, original + 1);
    BOOST_CHECK(!verify());
    z.set(1, 0, 0, original);
    auto &last = p.aggregated_proof.fri_proof.fri_commitments_proof_part.final_polynomial;
    last[0] += 1;
    BOOST_CHECK(!verify());
    last[0] -= 1;
    auto &rounds = p.aggregated_proof.fri_proof.fri_round_proof.round_proofs;
    rounds[0][0].y[0][0] += 1;
    BOOST_CHECK(!verify());
    rounds[0][0].y[0][0] -= 1;
    rounds[0][0].y.clear();
    BOOST_CHECK(!verify());
    z.set_poly_points_number(1, 0, 0);
    BOOST_CHECK(!verify());
    p.partial_proofs.pop_back();
    BOOST_CHECK(!verify());
}

BOOST_AUTO_TEST_CASE(opening_values_enter_the_aggregate_challenge) {
    using namespace protocol;
    scheme pcs(native::fri(512));
    pcs.set_batch_size(1, 1);
    pcs.append_eval_point(1, 0, value(41));
    pcs._z.set_batch_size(1, 1);
    pcs._z.set_poly_points_number(1, 0, 1);
    auto theta = [&](const value &claim) {
        pcs._z.set(1, 0, 0, claim);
        scheme::transcript_type partial, batch, shared;
        BOOST_REQUIRE(pcs.absorb_opening_claims(partial));
        batch(partial.challenge<field>());
        shared(batch.challenge<field>());
        return shared.challenge<field>();
    };
    BOOST_CHECK(theta(value(97)) != theta(value(98)));
}
