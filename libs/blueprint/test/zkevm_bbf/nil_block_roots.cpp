#define BOOST_TEST_MODULE blueprint_zkevm_bbf_nil_block_roots

#include <cstdint>
#include <vector>

#include <boost/test/unit_test.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/babybear.hpp>
#include <nil/blueprint/bbf/circuit_builder.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/circuits/nil_block_roots.hpp>

#include "circuit_test_fixture.hpp"

namespace {
    using field = nil::crypto3::algebra::fields::babybear;
    using roots_reader = nil_block_data_roots<std::uint8_t>;
    using header_circuit = zkevm_small_field::nil_block_roots<field, GenerationStage::assignment>;
    using builder_type = circuit_builder<field, zkevm_small_field::nil_block_roots>;
}    // namespace

BOOST_GLOBAL_FIXTURE(zkEVMGlobalFixture);
BOOST_FIXTURE_TEST_SUITE(nil_block_data, CircuitTestFixture)

BOOST_AUTO_TEST_CASE(roots_in_public_header) {
    std::vector<std::uint8_t> header(572);
    for (std::size_t i = 0; i < header.size(); ++i) {
        header[i] = static_cast<std::uint8_t>(i);
    }
    header[536] = 0x1c;
    header[537] = 0x02;
    header[538] = 0;
    header[539] = 0;
    const auto decoded = roots_reader::read(header);
    builder_type builder;
    header_circuit::input_type input(header.begin(), header.end());
    auto [assignment, component, description] = builder.assign(input);
    BOOST_REQUIRE(builder.is_satisfied(assignment, {.thread_pool_size = 1}));
    for (std::size_t i = 0; i < 32; ++i) {
        BOOST_CHECK_EQUAL(decoded.in_transactions_root[i], header[72 + i]);
        BOOST_CHECK_EQUAL(decoded.out_transactions_root[i], header[104 + i]);
        BOOST_CHECK_EQUAL(decoded.receipts_root[i], header[144 + i]);
        BOOST_CHECK_EQUAL(component.roots.in_transactions_root[i], decoded.in_transactions_root[i]);
        BOOST_CHECK_EQUAL(component.roots.out_transactions_root[i], decoded.out_transactions_root[i]);
        BOOST_CHECK_EQUAL(component.roots.receipts_root[i], decoded.receipts_root[i]);
    }
    if (generate_proof) {
        using proof_field = nil::crypto3::algebra::fields::babybear_fp4;
        auto expected = header_circuit::verifier_public_inputs<proof_field>(header);
        auto different_receipts_root = expected;
        different_receipts_root[0][144] += 1;
        BOOST_CHECK(check_proof<proof_field>(builder.get_circuit(), assignment, description,
                                             {{expected, true}, {different_receipts_root, false}}));
    }
    assignment.public_input(0, 72) += 1;
    BOOST_CHECK(!builder.is_satisfied(assignment, {.thread_pool_size = 1}));
}

BOOST_AUTO_TEST_CASE(requires_exact_length_and_bytes) {
    builder_type builder;
    for (auto size : {571u, 573u}) {
        BOOST_CHECK_THROW(roots_reader::read(std::vector<std::uint8_t>(size)), std::invalid_argument);
        BOOST_CHECK_THROW(header_circuit::verifier_public_inputs<field>(std::vector<std::uint8_t>(size)),
                          std::invalid_argument);
        BOOST_CHECK_THROW(builder.assign(header_circuit::input_type(size)), std::invalid_argument);
    }
    std::vector<std::uint8_t> invalid_header(572);
    BOOST_CHECK_THROW(roots_reader::read(invalid_header), std::invalid_argument);
    header_circuit::input_type input(572);
    auto [bad_offset, unused, desc] = builder.assign(input);
    BOOST_CHECK(!builder.is_satisfied(bad_offset, {.thread_pool_size = 1}));
    input[536] = 0x1c;
    input[537] = 0x02;
    input.back() = 256;
    auto [assignment, component, description] = builder.assign(input);
    BOOST_CHECK(!builder.is_satisfied(assignment, {.thread_pool_size = 1}));
}

BOOST_AUTO_TEST_SUITE_END()
