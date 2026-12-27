#define BOOST_TEST_MODULE blueprint_zkevm_bbf_identity

#include <algorithm>
#include <array>
#include <cstdint>
#include <limits>

#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/fields/arithmetic_params/babybear.hpp>
#include <nil/crypto3/algebra/fields/babybear/base_field.hpp>
#include <nil/blueprint/bbf/circuit_builder.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/precompiles/identity.hpp>

namespace {
    using namespace nil::blueprint::bbf;
    namespace precompiles = zkevm_small_field::precompiles;
    using field = nil::crypto3::algebra::fields::babybear;
    using identity = precompiles::identity<field, GenerationStage::assignment>;
    using builder_type = circuit_builder<field, precompiles::identity, std::size_t>;

    identity::input_type make_input(std::uint64_t gas, std::size_t size) {
        identity::input_type input {};
        for (auto &limb : input.gas) {
            limb = gas & 0xffffu;
            gas >>= 16;
        }
        input.message.resize(size);
        for (std::size_t i = 0; i < size; ++i) {
            input.message[i] = static_cast<std::uint8_t>(255u - i);
        }
        return input;
    }

    std::uint64_t gas_from_limbs(const identity::gas_type &limbs) {
        std::uint64_t gas = 0;
        for (std::size_t i = limbs.size(); i > 0; --i) {
            gas = (gas << 16) | std::uint64_t(limbs[i - 1].to_integral());
        }
        return gas;
    }
}    // namespace

BOOST_AUTO_TEST_CASE(identity_checks_gas_at_word_boundaries) {
    struct example {
        std::size_t size;
        std::uint64_t cost;
    };
    const std::array examples = {example {0, 15},  example {1, 18},  example {31, 18},
                                 example {32, 18}, example {33, 21}, example {64, 21}};
    builder_type builder(64);
    for (const auto &example : examples) {
        const auto gas = example.cost + 1;
        const auto input = make_input(gas, example.size);
        auto [assignment, component, description] = builder.assign(input);
        BOOST_REQUIRE(builder.is_satisfied(assignment, {.thread_pool_size = 1}));
        BOOST_CHECK_EQUAL(component.required_gas, example.cost);
        BOOST_CHECK_EQUAL(component.input_size, example.size);
        BOOST_CHECK_EQUAL(component.output_size, example.size);
        BOOST_CHECK_EQUAL(component.success, 1);
        BOOST_CHECK_EQUAL(gas_from_limbs(component.gas_left), 1);
        for (std::size_t i = 0; i < component.output_bytes.size(); ++i) {
            BOOST_CHECK_EQUAL(component.output_bytes[i], i < example.size ? input.message[i] : 0);
        }
    }
}

BOOST_AUTO_TEST_CASE(identity_checks_exact_gas_and_out_of_gas) {
    builder_type builder(33);
    for (const auto gas : {std::uint64_t {0}, std::uint64_t {20}, std::uint64_t {21}, std::uint64_t {65536},
                           std::numeric_limits<std::uint64_t>::max()}) {
        const auto input = make_input(gas, 33);
        auto [assignment, component, description] = builder.assign(input);
        BOOST_REQUIRE(builder.is_satisfied(assignment, {.thread_pool_size = 1}));
        const bool succeeded = gas >= 21;
        BOOST_CHECK_EQUAL(component.success, succeeded);
        BOOST_CHECK_EQUAL(component.output_size, succeeded ? 33 : 0);
        BOOST_CHECK_EQUAL(gas_from_limbs(component.gas_left), succeeded ? gas - 21 : 0);
        for (std::size_t i = 0; i < component.output_bytes.size(); ++i) {
            BOOST_CHECK_EQUAL(component.output_bytes[i], succeeded ? input.message[i] : 0);
        }
    }

    builder_type empty_builder(0);
    auto [assignment, component, description] = empty_builder.assign(make_input(14, 0));
    BOOST_REQUIRE(empty_builder.is_satisfied(assignment, {.thread_pool_size = 1}));
    BOOST_CHECK_EQUAL(component.success, 0);
    BOOST_CHECK_EQUAL(component.output_size, 0);
    BOOST_CHECK_EQUAL(gas_from_limbs(component.gas_left), 0);
    BOOST_CHECK_THROW(empty_builder.assign(make_input(15, 1)), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(identity_rejects_malformed_witnesses) {
    builder_type builder(2);
    const auto input = make_input(23, 1);
    auto [honest, component, description] = builder.assign(input);
    BOOST_REQUIRE(builder.is_satisfied(honest, {.thread_pool_size = 1}));
    constexpr std::size_t input_size_col = 0;
    constexpr std::size_t success_col = 2;
    constexpr std::size_t output_size_col = 3;
    constexpr std::size_t input_byte_col = 4;
    constexpr std::size_t output_byte_col = 5;
    constexpr std::size_t gas_left_col = 19;

    auto wrong = honest;
    wrong.witness(output_byte_col, 1) = 0;
    BOOST_CHECK(!builder.is_satisfied(wrong, {.thread_pool_size = 1}));
    wrong = honest;
    wrong.witness(output_size_col, 0) = 0;
    BOOST_CHECK(!builder.is_satisfied(wrong, {.thread_pool_size = 1}));
    wrong = honest;
    wrong.witness(input_size_col, 0) = 2;
    BOOST_CHECK(!builder.is_satisfied(wrong, {.thread_pool_size = 1}));
    wrong = honest;
    wrong.witness(input_byte_col, 1) = 256;
    wrong.witness(output_byte_col, 1) = 256;
    BOOST_CHECK(!builder.is_satisfied(wrong, {.thread_pool_size = 1}));
    wrong = honest;
    wrong.witness(input_byte_col, 2) = 1;
    wrong.witness(output_byte_col, 2) = 1;
    BOOST_CHECK(!builder.is_satisfied(wrong, {.thread_pool_size = 1}));
    wrong = honest;
    wrong.witness(gas_left_col, 0) = 6;
    BOOST_CHECK(!builder.is_satisfied(wrong, {.thread_pool_size = 1}));

    auto [failed, failed_component, failed_description] = builder.assign(make_input(17, 1));
    BOOST_REQUIRE(builder.is_satisfied(failed, {.thread_pool_size = 1}));
    wrong = failed;
    wrong.witness(success_col, 0) = 1;
    BOOST_CHECK(!builder.is_satisfied(wrong, {.thread_pool_size = 1}));
    wrong = failed;
    wrong.witness(output_byte_col, 1) = 255;
    BOOST_CHECK(!builder.is_satisfied(wrong, {.thread_pool_size = 1}));

    auto bad_input = input;
    bad_input.gas[0] = 0x10000;
    auto [bad_gas, bad_component, bad_description] = builder.assign(bad_input);
    BOOST_CHECK(!builder.is_satisfied(bad_gas, {.thread_pool_size = 1}));
}

BOOST_AUTO_TEST_CASE(identity_packs_the_full_gas_limb_range) {
    builder_type builder(33);
    auto [assignment, component, description] = builder.assign(make_input(20, 33));
    const auto &circuit = builder.get_circuit();
    const auto table_id = circuit.get_reserved_indices().at("chunk_16_bits/full");
    const auto &table = circuit.lookup_tables().at(table_id - 1);
    const auto &selector = assignment.selector(table.tag_index);
    const auto last_usable_row = description.usable_rows_amount - 1;
    BOOST_CHECK(selector[0].is_zero());
    BOOST_CHECK_EQUAL(selector[last_usable_row], 1);
    BOOST_CHECK(selector[description.usable_rows_amount].is_zero());

    // Insufficient gas leaves 0xffff in each internal subtraction limb.
    // Inspect the packed constants the prover uses.
    const auto contains_max_limb =
        std::any_of(table.lookup_options.begin(), table.lookup_options.end(), [&](const auto &option) {
            for (std::size_t row = 1; row <= last_usable_row; ++row) {
                if (!selector[row].is_zero() && assignment.constant(option[0].index, row) == 0xffffu) {
                    return true;
                }
            }
            return false;
        });
    BOOST_CHECK(contains_max_limb);
}
