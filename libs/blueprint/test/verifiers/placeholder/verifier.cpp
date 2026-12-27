//---------------------------------------------------------------------------//
// Copyright (c) 2024 Elena Tatuzova <e.tatuzova@nil.foundation>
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
#define BOOST_TEST_MODULE placeholder_verifier_test

#include <array>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <numeric>
#include <queue>
#include <stdexcept>
#include <type_traits>
#include <utility>
#include <vector>

#include <boost/test/unit_test.hpp>
#include "identity_examples.hpp"
#include <nil/crypto3/hash/keccak.hpp>
#include <nil/crypto3/zk/snark/systems/plonk/placeholder/verifier.hpp>
#include <nil/blueprint/components/systems/snark/plonk/verifier/verifier.hpp>
#include "../../test_plonk_component.hpp"

namespace {
    using namespace nil::blueprint::test::placeholder;
    namespace bp = nil::blueprint;
    using native_verifier = snark::placeholder_verifier<field, params>;
    using proof_wire = wire::placeholder_proof<base, proof>;
    using values = bp::components::detail::placeholder_proof_wrapper<params>;

    std::vector<std::uint8_t> read_file(const char *name) {
        const auto path = std::filesystem::path(BLUEPRINT_PLACEHOLDER_DATA_DIR) / name;
        std::ifstream file(path, std::ios::binary);
        if (!file) {
            throw std::runtime_error("Cannot open " + path.string());
        }
        return {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
    }

    template<typename Wire>
    Wire decode(const std::vector<std::uint8_t> &bytes) {
        Wire result;
        auto pos = bytes.begin();
        if (result.read(pos, bytes.size()) != nil::marshalling::status_type::success || pos != bytes.end()) {
            throw std::runtime_error("Invalid or incomplete Placeholder fixture");
        }
        return result;
    }

    template<typename Layout = bp::witness_layout::flexible>
    using verifier = bp::components::plonk_verifier<field, params, Layout>;

    enum class check_mode { valid, prove_verifier, wrong_identity };

    template<std::size_t Width, typename Layout = bp::witness_layout::flexible>
    void check_circuit(const constraint_system &cs, const common_data &data, const proof &p, field::value_type xi,
                       const params::public_input_type &public_inputs = {}, check_mode mode = check_mode::valid) {
        using component = verifier<Layout>;
        const auto &fri = data.commitment_params;
        std::array<std::uint32_t, Width> wires;
        std::iota(wires.begin(), wires.end(), 0);
        component instance(wires, std::array<std::uint32_t, 1> {0}, std::array<std::uint32_t, 1> {0}, params {}, cs,
                           data, fri);
        typename component::input_type input(instance.openings, instance.dfri.fri_params);
        const values wrapped(instance.openings, instance.dfri.fri_params, p, public_inputs);
        BOOST_REQUIRE_EQUAL(input.all_vars().size(), wrapped.vector().size());
        BOOST_REQUIRE_EQUAL(instance.witness_amount(), bp::witness_layout::columns<Layout>(Width));
        BOOST_REQUIRE_EQUAL(instance.rows_amount, component::get_rows_amount(Width, params {}, cs, data, fri));
        const auto selectors = component::get_gate_manifest(Width, params {}, cs, data, fri).get_gates_amount();
        snark::plonk_table_description<field> desc(Width, 1, 1, selectors + component::max_batch_selectors);
        auto check = [xi](auto &table, typename component::result_type &result) {
            BOOST_CHECK(var_value(table, result.evaluation_challenge) == xi);
            BOOST_CHECK(var_value(table, result.expected_quotient) == var_value(table, result.opened_quotient));
        };
        auto mismatch = [xi](auto &table, typename component::result_type &result) {
            BOOST_CHECK(var_value(table, result.evaluation_challenge) == xi);
            BOOST_CHECK(var_value(table, result.expected_quotient) != var_value(table, result.opened_quotient));
        };
        using hash_type = nil::crypto3::hashes::keccak_1600<256>;
        const auto strong = bp::connectedness_check_type::type::STRONG;
        auto reject = [&](const auto &bad, const auto &check_result) {
            nil::crypto3::test_component_to_fail<component, field, hash_type, 9>(
                instance, desc, bad, check_result, input, strong, params {}, cs, data, fri);
        };
        if (mode == check_mode::wrong_identity) {
            reject(wrapped.vector(), mismatch);
            return;
        }
        // Prove the verifier itself on the case that exercises all eight identities.
        const bool prove = mode == check_mode::prove_verifier || TEST_PLONK_COMPONONENT_VERIFY_REAL_PLACEHOLDER_PROOF;
        nil::crypto3::test_component_extended<component, field, hash_type, 9>(
            instance, desc, wrapped.vector(), check, input, true, strong, "", prove, params {}, cs, data, fri);
        if (!public_inputs.empty()) {
            BOOST_CHECK_THROW(values(instance.openings, instance.dfri.fri_params, p), std::invalid_argument);
            auto extra = public_inputs;
            extra.front().push_back(field::value_type::one());
            BOOST_CHECK_THROW(values(instance.openings, instance.dfri.fri_params, p, extra), std::invalid_argument);
            auto wrong_public_input = wrapped.vector();
            wrong_public_input.at(input.public_inputs.front().at(1).rotation) += field::value_type::one();
            reject(wrong_public_input, check);
        }
        if (!cs.lookup_gates().empty() || data.permutation_parts > 1) {
            auto changed = wrapped.vector();
            const auto offset = cs.lookup_gates().empty() ?
                                    instance.openings.offsets.at({snark::PERMUTATION_BATCH, 1}) :
                                    instance.openings.offsets.at({snark::LOOKUP_BATCH, 0});
            changed.at(input.lpc.evaluations.at(offset).rotation) += field::value_type::one();
            reject(changed, mismatch);
        }
        if constexpr (Layout::is_fixed) {
            auto changed = wrapped.vector();
            auto last = instance.openings.batches.at(snark::QUOTIENT_BATCH) - 1;
            const auto offset = instance.openings.offsets.at({snark::QUOTIENT_BATCH, last});
            changed.at(input.lpc.evaluations.at(offset).rotation) += field::value_type::one();
            reject(changed, mismatch);

            auto corrupted = wrapped.vector();
            corrupted.at(input.lpc.evaluations.front().rotation) += field::value_type::one();
            reject(corrupted, mismatch);
        }
    }

    BOOST_AUTO_TEST_CASE(gates_without_copy_constraints) {
        const auto example = make_gate_example();
        check_circuit<15>(example.cs, *example.data, example.p, example.xi);

        // Keep every commitment, opening and challenge unchanged. Only the PLONK
        // equality can reject the altered source relation.
        using var = constraint_system::variable_type;
        const var x(0, 0, true), y(1, 0, true), z(2, 0, true);
        const constraint_system other({{0, x * y + z}}, {});
        check_circuit<15>(other, *example.data, example.p, example.xi, {}, check_mode::wrong_identity);
    }

    BOOST_AUTO_TEST_CASE(split_permutation_and_public_input) {
        const auto example = make_split_permutation_example();
        BOOST_REQUIRE_EQUAL(example.data->permutation_parts, 2);
        check_circuit<15>(example.cs, *example.data, example.p, example.xi, example.public_inputs);

        auto reordered = *example.data;
        std::swap(reordered.permuted_columns.front(), reordered.permuted_columns.back());
        check_circuit<15>(example.cs, reordered, example.p, example.xi, example.public_inputs,
                          check_mode::wrong_identity);
    }

    BOOST_AUTO_TEST_CASE(log_derivative_lookup) {
        const auto example = make_lookup_example();
        check_circuit<15>(example.cs, *example.data, example.p, example.xi, {}, check_mode::prove_verifier);

        auto lookups = example.cs.lookup_gates();
        auto &tuple = lookups.front().constraints.front().lookup_input;
        std::swap(tuple.front(), tuple.back());
        const constraint_system other(example.cs.gates(), example.cs.copy_constraints(), lookups,
                                      example.cs.lookup_tables());
        check_circuit<15>(other, *example.data, example.p, example.xi, {}, check_mode::wrong_identity);
    }

    BOOST_AUTO_TEST_CASE(lookup_only_with_two_tables) {
        const auto example = make_lookup_example(true);
        BOOST_REQUIRE_EQUAL(example.data->permutation_parts, 0);
        check_circuit<15>(example.cs, *example.data, example.p, example.xi);
    }

    BOOST_AUTO_TEST_CASE(single_column_permutation_and_all_rows_selector) {
        const auto example = make_single_column_example();
        BOOST_REQUIRE_EQUAL(example.data->permuted_columns.size(), 1);
        check_circuit<15>(example.cs, *example.data, example.p, example.xi);
    }

    BOOST_AUTO_TEST_CASE(merkle_tree_poseidon) {
        auto cs = wire::make_plonk_constraint_system<endian, constraint_system>(
            decode<wire::plonk_constraint_system<base, constraint_system>>(read_file("circuit.crct")));
        auto data = wire::make_placeholder_common_data<endian, common_data>(
            decode<wire::placeholder_common_data<base, common_data>>(read_file("common.dat")));
        const auto bytes = read_file("proof.bin");
        const auto p = wire::make_placeholder_proof<endian, proof>(decode<proof_wire>(bytes));
        const auto &fri = data->commitment_params;
        auto encoded = wire::fill_placeholder_proof<endian, proof>(p, fri);
        std::vector<std::uint8_t> round_trip(encoded.length());
        auto out = round_trip.begin();
        BOOST_REQUIRE(encoded.write(out, round_trip.size()) == nil::marshalling::status_type::success);
        BOOST_REQUIRE(out == round_trip.end());
        BOOST_REQUIRE(round_trip == bytes);

        scheme lpc(fri);
        BOOST_REQUIRE(native_verifier::process(*data, p, data->desc, cs, lpc));
        scheme challenge_scheme(fri);
        scheme::transcript_type transcript;
        std::queue<field::value_type> challenges;
        field::value_type xi;
        native_verifier::fill_challenge_queue(*data, p, cs, challenge_scheme, transcript, challenges, xi);

        using fixed = verifier<bp::witness_layout::fixed<15>>;
        static_assert(std::is_same_v<fixed::dfri_component_type::layout_type, bp::witness_layout::fixed<15>>);
        BOOST_CHECK_EQUAL(fixed::get_rows_amount(42, params {}, cs, *data, fri),
                          verifier<>::get_rows_amount(15, params {}, cs, *data, fri));
        BOOST_CHECK_GT(fixed::get_rows_amount(42, params {}, cs, *data, fri),
                       verifier<>::get_rows_amount(42, params {}, cs, *data, fri));
        BOOST_CHECK_EQUAL(fixed::get_gate_manifest(42, params {}, cs, *data, fri).get_gates_amount(),
                          verifier<>::get_gate_manifest(15, params {}, cs, *data, fri).get_gates_amount());
        BOOST_CHECK_THROW(fixed::get_rows_amount(14, params {}, cs, *data, fri), std::invalid_argument);

        check_circuit<15>(cs, *data, p, xi);
        check_circuit<42>(cs, *data, p, xi);
        check_circuit<84>(cs, *data, p, xi);
        check_circuit<168>(cs, *data, p, xi);
        check_circuit<42, bp::witness_layout::fixed<15>>(cs, *data, p, xi);
    }

    BOOST_AUTO_TEST_CASE(reject_incomplete_or_trailing_proof_data) {
        auto bytes = read_file("proof.bin");
        BOOST_REQUIRE(!bytes.empty());
        bytes.push_back(0);
        BOOST_CHECK_THROW(decode<proof_wire>(bytes), std::runtime_error);
        bytes.resize(bytes.size() - 2);
        BOOST_CHECK_THROW(decode<proof_wire>(bytes), std::runtime_error);
    }
}    // namespace
