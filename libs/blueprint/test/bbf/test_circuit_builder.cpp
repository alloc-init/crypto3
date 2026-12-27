//---------------------------------------------------------------------------//
// Copyright (c) 2024 Alexey Yashunsky <a.yashunsky@nil.foundation>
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

#define BOOST_TEST_MODULE blueprint_plonk_circuit_builder_test

#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/curves/pallas.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/pallas.hpp>
#include <nil/crypto3/algebra/curves/vesta.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/vesta.hpp>
#include <nil/crypto3/algebra/random_element.hpp>

#include <nil/crypto3/hash/algorithm/hash.hpp>
#include <nil/crypto3/hash/sha2.hpp>
#include <nil/crypto3/hash/keccak.hpp>

#include <nil/crypto3/zk/snark/arithmetization/plonk/params.hpp>

#include <nil/blueprint/blueprint/plonk/circuit.hpp>
#include <nil/blueprint/blueprint/plonk/assignment.hpp>
#include <nil/blueprint/bbf/circuit_builder.hpp>
// #include <nil/blueprint/bbf/is_zero.hpp>
#include <nil/blueprint/bbf/micro_range_check.hpp>

#include <nil/crypto3/zk/snark/systems/plonk/placeholder/prover.hpp>
#include <nil/crypto3/zk/snark/systems/plonk/placeholder/verifier.hpp>
#include <nil/crypto3/zk/snark/systems/plonk/placeholder/params.hpp>
#include <nil/crypto3/zk/snark/systems/plonk/placeholder/preprocessor.hpp>

using namespace nil::crypto3;
using namespace nil::blueprint;

template<typename FieldType>
bool check_proof(const circuit<zk::snark::plonk_constraint_system<FieldType>> &bp,
                 const zk::snark::plonk_assignment_table<FieldType> &assignment,
                 const zk::snark::plonk_table_description<FieldType> &desc) {

    std::size_t Lambda = 9;

    typedef nil::crypto3::zk::snark::placeholder_circuit_params<FieldType> circuit_params;
    using transcript_hash_type = nil::crypto3::hashes::keccak_1600<256>;
    using merkle_hash_type = nil::crypto3::hashes::keccak_1600<256>;
    using transcript_type =
        typename nil::crypto3::zk::transcript::fiat_shamir_heuristic_sequential<transcript_hash_type>;
    using lpc_params_type = nil::crypto3::zk::commitments::list_polynomial_commitment_params<merkle_hash_type,
                                                                                             transcript_hash_type,
                                                                                             2    // m
                                                                                             >;

    using lpc_type = nil::crypto3::zk::commitments::list_polynomial_commitment<FieldType, lpc_params_type>;
    using lpc_scheme_type = typename nil::crypto3::zk::commitments::lpc_commitment_scheme<lpc_type>;
    using lpc_placeholder_params_type = nil::crypto3::zk::snark::placeholder_params<circuit_params, lpc_scheme_type>;
    typename lpc_type::fri_type::params_type fri_params(1, std::ceil(log2(assignment.rows_amount())), Lambda, 2);
    lpc_scheme_type lpc_scheme(fri_params);

    std::cout << "Public preprocessor" << std::endl;
    typename nil::crypto3::zk::snark::placeholder_public_preprocessor<FieldType, lpc_placeholder_params_type>::
        preprocessed_data_type lpc_preprocessed_public_data =
            nil::crypto3::zk::snark::placeholder_public_preprocessor<FieldType, lpc_placeholder_params_type>::process(
                bp, assignment.public_table(), desc, lpc_scheme, 10);

    std::cout << "Private preprocessor" << std::endl;
    typename nil::crypto3::zk::snark::placeholder_private_preprocessor<FieldType, lpc_placeholder_params_type>::
        preprocessed_data_type lpc_preprocessed_private_data =
            nil::crypto3::zk::snark::placeholder_private_preprocessor<FieldType, lpc_placeholder_params_type>::process(
                bp, assignment.private_table(), desc);

    std::cout << "Prover" << std::endl;
    auto lpc_proof = nil::crypto3::zk::snark::placeholder_prover<FieldType, lpc_placeholder_params_type>::process(
        lpc_preprocessed_public_data, std::move(lpc_preprocessed_private_data), desc, bp, lpc_scheme);

    // We must not use the same instance of lpc_scheme.
    lpc_scheme_type verifier_lpc_scheme(fri_params);

    std::cout << "Verifier" << std::endl;
    bool verifier_res = nil::crypto3::zk::snark::placeholder_verifier<FieldType, lpc_placeholder_params_type>::process(
        *lpc_preprocessed_public_data.common_data, lpc_proof, desc, bp, verifier_lpc_scheme);
    return verifier_res;
}

static const std::size_t random_tests_amount = 5;

namespace {
    template<typename FieldType, bbf::GenerationStage stage>
    class two_dynamic_tables : public bbf::generic_component<FieldType, stage> {
        using base = bbf::generic_component<FieldType, stage>;
        using typename base::context_type;

    public:
        using typename base::table_params;
        using typename base::TYPE;
        using input_type = std::size_t;
        static constexpr std::size_t rows = 512;

        static table_params get_minimal_requirements() {
            return {4, 0, 0, rows};
        }
        static void allocate_public_inputs(context_type &, input_type &) {
        }

        two_dynamic_tables(context_type &context, const input_type &offset) : base(context, false) {
            for (std::size_t row = 0; row < rows; ++row) {
                TYPE a, b, query_a, query_b;
                if constexpr (stage == bbf::GenerationStage::assignment) {
                    a = row + offset;
                    b = 2 * row + offset;
                    query_a = a;
                    query_b = b;
                }
                this->allocate(a, 0, row);
                this->allocate(b, 1, row);
                this->allocate(query_a, 2, row);
                this->allocate(query_b, 3, row);
                this->lookup(query_a, "first_dynamic");
                this->lookup(query_b, "second_dynamic");
            }
            this->lookup_table("first_dynamic", {0}, 0, rows);
            this->lookup_table("second_dynamic", {1}, 0, rows);
        }
    };
}    // namespace

BOOST_AUTO_TEST_SUITE(blueprint_plonk_test_suite)

BOOST_AUTO_TEST_CASE(parallel_lookup_checks_use_current_assignment_tables) {
    using field = algebra::curves::pallas::base_field_type;
    bbf::circuit_builder<field, two_dynamic_tables> builder;
    for (std::size_t offset : {0u, 1024u}) {
        auto [assignment, component, description] = builder.assign(offset);
        BOOST_REQUIRE(builder.is_satisfied(assignment, {.thread_pool_size = 4}));
        for (auto column : {2u, 3u}) {
            auto invalid = assignment;
            // Four worker batches contain a query missing from its respective table.
            for (auto row : {1u, 101u, 201u, 301u}) {
                invalid.witness(column, row) = 4096;
            }
            BOOST_CHECK(!builder.is_satisfied(invalid, {.thread_pool_size = 4}));
        }
    }
}

BOOST_AUTO_TEST_CASE(blueprint_plonk_cicruit_builder_test) {
    using field_type = typename algebra::curves::pallas::base_field_type;
    using integral_type = typename field_type::integral_type;
    using value_type = typename field_type::value_type;

    nil::crypto3::random::algebraic_engine<field_type> generate_random;
    boost::random::mt19937 seed_seq;
    generate_random.seed(seed_seq);

    integral_type base16 = integral_type(1) << 16;
    integral_type base17 = integral_type(1) << 17;
    bbf::circuit_builder<field_type, bbf::micro_range_check> builder;
    const auto check_input = [&](value_type input) {
        BOOST_TEST_CONTEXT("16-bit range check for " << input) {
            auto [assignment, component, description] = builder.assign(input);
            BOOST_CHECK(component.input == input);
            BOOST_CHECK(assignment.public_input(0, 0) == input);
            const bool in_range = input.to_integral() < base16;
            BOOST_REQUIRE_EQUAL(builder.is_satisfied(assignment), in_range);
            if (in_range) {
                BOOST_CHECK(check_proof(builder.get_circuit(), assignment, description));
                assignment.public_input(0, 0) += 1;
                BOOST_CHECK(!builder.is_satisfied(assignment));
            }
        }
    };

    check_input(0);
    check_input(value_type(base16 - 1));
    check_input(value_type(base16));
    for (std::size_t i = 0; i < random_tests_amount; i++) {
        auto random_input = value_type(integral_type(generate_random().to_integral()) % (i % 2 ? base16 : base17));
        check_input(random_input);
    }
}

BOOST_AUTO_TEST_SUITE_END()
