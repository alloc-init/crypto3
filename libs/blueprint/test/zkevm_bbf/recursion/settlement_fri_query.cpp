#define BOOST_TEST_MODULE blueprint_settlement_fri_query

#include <fstream>
#include <queue>
#include <boost/test/unit_test.hpp>
#include <nil/blueprint/zkevm_bbf/ethereum_l1_proof.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/ethereum_l1_json.hpp>
#include <nil/blueprint/zkevm_bbf/recursion/settlement_fri_query.hpp>
#include "../circuit_test_fixture.hpp"

BOOST_GLOBAL_FIXTURE(zkEVMGlobalFixture);

BOOST_FIXTURE_TEST_CASE(folds_the_native_settlement_queries, CircuitTestFixture) {
    using namespace nil::blueprint::bbf;
    namespace settlement = ethereum_l1_proof_detail;
    namespace fri = nil::crypto3::zk::algorithms;
    using field = settlement::field;
    using value = field::value_type;
    using fri_type = settlement::lpc::fri_type;
    using verifier = settlement::snark::placeholder_verifier<field, settlement::params>;
    using component = zkevm_recursion::settlement_fri_query<field, GenerationStage::assignment>;
    const auto parent = ethereum_block_identity("f0e97e1cf7a7d7935d24be7746918ce2751ea81f7cd93c939ed482ece5f5091b");
    const auto child = ethereum_block_identity("2030f0f12bfc64e7b50e381089b9902f9ccbfebae659dfaf0cbe020f09fd0dc3");
    std::ifstream file(std::string(TEST_DATA_DIR) + "ethereum_l1_transfer/mainnet.json");
    const auto block = read_ethereum_l1_block(file);
    const auto bytes = prove_ethereum_l1_block(block, parent, child, 1);
    BOOST_REQUIRE(verify_ethereum_l1_block(block, parent, child, 1, bytes));
    settlement::encoded_proof wire;
    auto it = bytes.begin();
    BOOST_REQUIRE(wire.read(it, bytes.size()) == nil::marshalling::status_type::success);
    const auto p = settlement::wire::make_placeholder_proof<settlement::endian, settlement::proof>(wire);
    const auto &opening = p.eval_proof.eval_proof;
    const auto &f = opening.fri_proof;

    settlement::builder child_builder;
    auto table = child_builder.get_presets();
    auto public_values = authenticate_ethereum_l1_block(block, parent, child, 1);
    proof_public_input<field> child_statement(1);
    public_values.visit([&](const auto &v) {
        table.public_input(0, child_statement[0].size()) = v;
        child_statement[0].push_back(v);
    });
    auto desc = table.get_description();
    desc.usable_rows_amount = table.rows_amount();
    desc.rows_amount = settlement::snark::basic_padding(table);
    const auto protocol = settlement::fri(desc.rows_amount);
    const auto &cs = child_builder.get_circuit();
    settlement::scheme setup(protocol), pcs(protocol);
    const auto pub = settlement::preprocessor::process(cs, table.public_table(), desc, setup, 10);
    const auto &common = *pub.common_data;
    settlement::scheme::transcript_type transcript(std::vector<std::uint8_t> {});
    auto start = transcript;
    std::queue<value> queue;
    value challenge, consolidated;
    verifier::fill_challenge_queue(common, p, cs, pcs, start, queue, challenge);
    BOOST_REQUIRE(
        verifier::verify_partial_proof(common, p, desc, cs, pcs, child_statement, transcript, consolidated, challenge));
    auto commitments = p.commitments;
    commitments[settlement::snark::FIXED_VALUES_BATCH] = common.commitments.fixed_values;
    for (const auto &[id, digest] : commitments)
        transcript(digest);
    const auto theta = transcript.challenge<field>();
    const auto points = pcs.get_total_points();
    std::vector<value> u(points);
    std::vector<nil::crypto3::math::polynomial<value>> v(points);
    std::vector<std::vector<std::tuple<std::size_t, std::size_t>>> polys(points);
    value power = value::one();
    pcs.generate_U_V_polymap(u, v, polys, opening.z, theta, power, points);
    const auto alphas = fri::generate_alphas<fri_type>(f.fri_roots, protocol, transcript);
    BOOST_REQUIRE_EQUAL(protocol.max_degree >> protocol.r, 1u);
    BOOST_REQUIRE_EQUAL(f.query_proofs.size(), protocol.lambda);
    circuit_builder<field, zkevm_recursion::settlement_fri_query, std::size_t> builder(protocol.degree_log);
    bool first = true;
    for (const auto &q : f.query_proofs) {
        typename fri_type::polynomial_values_type first_opening;
        std::uint64_t query_index;
        value x;
        BOOST_REQUIRE(fri::verify_initial_proof_and_return_combined_Q_values<fri_type>(
            q.initial_proof, u, polys, v, protocol, commitments, theta, 2, protocol.D[0]->size(), 0, transcript,
            first_opening, x, query_index));
        component::input_type in;
        in.index = query_index;
        in.challenges = alphas;
        in.evaluations.push_back(first_opening.at(0));
        for (const auto &round : q.round_proofs) {
            in.evaluations.push_back(round.y.at(0));
            in.leaf_indices.push_back(round.p.leaf_index());
        }
        in.final_coefficients.assign(f.final_polynomial.begin(), f.final_polynomial.end());
        auto [assignment, used, description] = builder.assign(in);
        BOOST_REQUIRE(builder.is_satisfied(assignment, {.thread_pool_size = 1}));
        if (!first)
            continue;
        first = false;
        auto rejects = [&](component::input_type changed) {
            auto [bad, component, d] = builder.assign(changed);
            BOOST_CHECK(!builder.is_satisfied(bad, {.thread_pool_size = 1}));
        };
        auto wrong = in;
        wrong.index += protocol.D[0]->size();
        rejects(wrong);
        wrong = in;
        wrong.index = query_index ^ 1;
        rejects(wrong);
        wrong = in;
        wrong.challenges.front() += 1;
        rejects(wrong);
        wrong = in;
        wrong.leaf_indices.back() += 1;
        rejects(wrong);
        wrong = in;
        std::swap(wrong.evaluations[1][0], wrong.evaluations[1][1]);
        rejects(wrong);
        wrong = in;
        const auto last_size = protocol.D.back()->size();
        const auto selected = (query_index % (last_size / 2)) / (last_size / 4);
        wrong.evaluations.back()[1 - selected] += 1;
        rejects(wrong);
        wrong = in;
        wrong.final_coefficients[0] += 1;
        rejects(wrong);
        wrong = in;
        wrong.final_coefficients.resize(3, value::one());
        BOOST_CHECK_THROW(builder.assign(wrong), std::invalid_argument);
        if (generate_proof) {
            proof_public_input<field> statement(1);
            in.final_coefficients.resize(2);
            in.visit([&](const value &cell) { statement[0].push_back(cell); });
            auto changed = statement;
            changed[0][1] += 1;
            BOOST_REQUIRE(check_proof<field>(builder.get_circuit(), assignment, description,
                                             {{statement, true}, {changed, false}}));
        }
    }
}

BOOST_AUTO_TEST_CASE(constant_final_polynomial_and_paired_domain_indices) {
    using namespace nil::blueprint::bbf;
    using field = ethereum_l1_proof_detail::field;
    using component = zkevm_recursion::settlement_fri_query<field, GenerationStage::assignment>;
    circuit_builder<field, zkevm_recursion::settlement_fri_query, std::size_t> builder(2);
    // At degree log 2 the initial FRI domain has 16 points and eight leaves.
    // The full query indices 5 and 13 open the same ordered pair and fold.
    component::input_type in;
    in.challenges = {3};
    in.leaf_indices = {5};
    in.evaluations = {{{7, 7}}, {{7, 7}}};
    in.final_coefficients = {7};
    for (auto index : {5, 13}) {
        in.index = index;
        auto [assignment, used, desc] = builder.assign(in);
        BOOST_CHECK(builder.is_satisfied(assignment, {.thread_pool_size = 1}));
    }
}
