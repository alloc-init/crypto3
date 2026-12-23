#define BOOST_TEST_MODULE blueprint_zkevm_bbf_keccak

#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <vector>

#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/fields/babybear/base_field.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/babybear.hpp>
#include <nil/blueprint/bbf/circuit_builder.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/circuits/bytecode_with_keccak.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/circuits/keccak.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/circuits/ethereum_l1_native_keccak.hpp>
#include "circuit_test_fixture.hpp"

using namespace nil::blueprint;
using namespace nil::blueprint::bbf;

using field_type = nil::crypto3::algebra::fields::babybear;
template<typename FieldType, GenerationStage stage>
using standalone_keccak = zkevm_small_field::zkevm_keccak<FieldType, stage>;
using keccak = standalone_keccak<field_type, GenerationStage::assignment>;
using builder_type = circuit_builder<field_type, standalone_keccak, std::size_t>;

template<typename Field, GenerationStage stage>
using compact_native_keccak =
    zkevm_small_field::ethereum_l1_native_keccak<Field, stage, zkevm_small_field::keccak_f1600_layout::compact_v2>;

BOOST_FIXTURE_TEST_CASE(compact_keccak_verifies_the_public_abc_digest, CircuitTestFixture) {
    using namespace zkevm_small_field;
    native_keccak_shape shape;
    shape.public_bytes = 35;
    shape.set_messages(
        {{3, {{keccak_source::instance, 0}, {keccak_source::instance, 1}, {keccak_source::instance, 2}}}});
    const auto original =
        ethereum_l1_native_keccak<field_type, GenerationStage::constraints>::get_minimal_requirements(shape);
    const auto compact =
        compact_native_keccak<field_type, GenerationStage::constraints>::get_minimal_requirements(shape);
    BOOST_CHECK_EQUAL(original.witnesses, 95u);
    BOOST_CHECK_EQUAL(compact.witnesses, 89u);
    BOOST_CHECK_EQUAL(original.rows, 1674u);
    BOOST_CHECK_EQUAL(compact.rows, 1676u);
    circuit_builder<field_type, compact_native_keccak, native_keccak_shape> builder(shape);
    compact_native_keccak<field_type, GenerationStage::assignment>::input_type input;
    std::vector<std::uint8_t> bytes {'a', 'b', 'c'};
    const auto digest = hex_string_to_bytes("0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45");
    bytes.insert(bytes.end(), digest.begin(), digest.end());
    input.instance.assign(bytes.begin(), bytes.end());
    auto [assignment, component, desc] = builder.assign(input);
    BOOST_REQUIRE(builder.is_satisfied(assignment, {.thread_pool_size = 2}));
    BOOST_CHECK_EQUAL(desc.rows_amount, 2048u);
    if (generate_proof) {
        using extension = nil::crypto3::algebra::fields::babybear_fp4;
        proof_public_input<extension> statement {std::vector<extension::value_type>(bytes.begin(), bytes.end())};
        auto wrong = statement;
        wrong[0].back() += 1;
        BOOST_REQUIRE(
            check_proof<extension>(builder.get_circuit(), assignment, desc, {{statement, true}, {wrong, false}}));
    }
    input.instance[0] += 1;
    auto [wrong_input, altered, metadata] = builder.assign(input);
    BOOST_CHECK(!builder.is_satisfied(wrong_input, {.thread_pool_size = 2}));
}

template<typename Field, GenerationStage stage>
using compact_sponge =
    zkevm_small_field::zkevm_keccak<Field, stage, false, false, zkevm_small_field::keccak_f1600_layout::compact_v2>;

template<template<typename, GenerationStage> class Sponge>
static void check_empty_and_full_rate_block() {
    circuit_builder<field_type, Sponge, std::size_t> builder(3);
    typename Sponge<field_type, GenerationStage::assignment>::input_type input;
    input.rlc_challenge = 7;
    input.private_input.new_buffer(std::vector<std::uint8_t> {});

    std::vector<std::uint8_t> message(136);
    for (std::size_t i = 0; i < message.size(); ++i) {
        message[i] = static_cast<std::uint8_t>(i);
    }
    input.private_input.new_buffer(message);

    auto [assignment, component, description] = builder.assign(input);
    BOOST_REQUIRE(builder.is_satisfied(assignment, {.thread_pool_size = 2}));

    input.private_input.input.back().second ^= 1;
    auto [incorrect_assignment, incorrect_component, incorrect_description] = builder.assign(input);
    BOOST_CHECK(!builder.is_satisfied(incorrect_assignment, {.thread_pool_size = 2}));
}

BOOST_AUTO_TEST_CASE(keccak_256_handles_an_empty_message_and_a_full_rate_block) {
    check_empty_and_full_rate_block<standalone_keccak>();
}

BOOST_AUTO_TEST_CASE(compact_sponge_handles_an_empty_message_and_a_full_rate_block) {
    check_empty_and_full_rate_block<compact_sponge>();
}

BOOST_AUTO_TEST_CASE(keccak_256_pads_the_last_byte_of_the_rate_block) {
    builder_type builder(1);
    keccak::input_type input;
    input.rlc_challenge = 11;
    input.private_input.new_buffer(std::vector<std::uint8_t>(135, 0x7d));
    auto [assignment, component, description] = builder.assign(input);
    BOOST_CHECK(builder.is_satisfied(assignment, {.thread_pool_size = 2}));

    input.private_input.new_buffer(std::vector<std::uint8_t> {});
    BOOST_CHECK_THROW(builder.assign(input), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(bytecode_and_keccak_check_the_same_bytes) {
    using bytecode = zkevm_small_field::bytecode_with_keccak<field_type, GenerationStage::assignment>;
    circuit_builder<field_type, zkevm_small_field::bytecode_with_keccak, std::size_t, std::size_t, std::size_t> builder(
        32, 2, 3);
    bytecode::input_type input;
    input.rlc_challenge = 0;
    input.bytecodes.new_buffer(std::vector<std::uint8_t> {});
    input.bytecodes.new_buffer(std::vector<std::uint8_t> {0x60, 0x42, 0x00});
    input.keccak_buffers = input.bytecodes;

    auto [assignment, component, description] = builder.assign(input);
    BOOST_REQUIRE(builder.is_satisfied(assignment, {.thread_pool_size = 2}));

    // Both message rows and the neutral row are in the published table. The
    // sponge reuses these columns on later rows, outside its lookup selector.
    const auto &summary =
        builder.get_circuit().get_reserved_dynamic_tables().at("keccak_bytecode_hashes")->lookup_table;
    constexpr std::size_t padding_row = 2;
    for (std::size_t row = 0; row <= padding_row; ++row) {
        BOOST_CHECK(assignment.selector(summary.tag_index, row) == 1);
    }
    BOOST_CHECK(assignment.selector(summary.tag_index, padding_row + 1) == 0);
    const auto &columns = summary.lookup_options.at(0);
    const auto empty_digest = w_to_16(nil::blueprint::bbf::zkevm_keccak_hash({}));
    BOOST_REQUIRE_EQUAL(columns.size(), 3 + empty_digest.size());
    for (std::size_t i = 0; i < empty_digest.size(); ++i) {
        BOOST_CHECK(assignment.witness(columns[3 + i].index, padding_row) == empty_digest[i]);
    }

    input.bytecodes.input.back().first[1] = 0x43;
    auto [incorrect_assignment, incorrect_component, incorrect_description] = builder.assign(input);
    BOOST_CHECK(!builder.is_satisfied(incorrect_assignment, {.thread_pool_size = 2}));
}
