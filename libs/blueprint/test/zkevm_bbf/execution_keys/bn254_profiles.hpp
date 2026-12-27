#pragma once

#include <nil/crypto3/algebra/curves/alt_bn128.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/alt_bn128.hpp>
#include <nil/blueprint/bbf/circuit_builder.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/circuits/zkevm.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/circuits/zkevm_wide.hpp>
#include "rollback_profile.hpp"

namespace execution_key_test {
    namespace snark = nil::crypto3::zk::snark;
    namespace commits = nil::crypto3::zk::commitments;
    using field = nil::crypto3::algebra::curves::alt_bn128_254::scalar_field_type;
    using extension = field;
    using hash = nil::crypto3::hashes::keccak_1600<256>;
    using native_lpc =
        commits::list_polynomial_commitment<field, commits::list_polynomial_commitment_params<hash, hash, 2>>;
    struct transcript_domains {
        static constexpr std::string_view lpc_openings_domain = "crypto3/blueprint-execution/lpc-openings/v1";
        static constexpr std::string_view fri_final_polynomial_domain = "crypto3/blueprint-execution/fri-final/v1";
        static constexpr std::string_view fri_query_domain = "crypto3/blueprint-execution/fri-query/v1";
    };
    struct lpc : native_lpc {
        struct fri_type : native_lpc::fri_type {
            using transcript_domains = execution_key_test::transcript_domains;
        };
    };
    using scheme = commits::lpc_commitment_scheme<lpc>;
    using params = snark::placeholder_params<snark::placeholder_circuit_params<field>, scheme>;
    using preprocess = snark::placeholder_public_preprocessor<field, params>;
    constexpr std::string_view key_tag = "C3BNVK01", proof_tag = "C3BNPF01";
    constexpr std::array<std::string_view, 6> profile_names {"baseline",   "static-paris", "static-nil",
                                                             "call-paris", "call-nil",     "limb-sstore-rollback"};
    using instance_columns = std::vector<std::vector<field::value_type>>;
#ifdef BLUEPRINT_TEST_BN254_WIDE
    template<typename Field, GenerationStage Stage>
    using executor = zkevm_big_field::zkevm_wide<Field, Stage>;
#else
    template<typename Field, GenerationStage Stage>
    using executor = zkevm_big_field::zkevm<Field, Stage>;
#endif
    inline auto protocol(size rows) {
        if (!std::has_single_bit(rows))
            throw std::invalid_argument("Invalid BN254 execution domain");
        return lpc::fri_type::params_type(1, std::bit_width(rows) - 1, 192, 2, false, 0);
    }
    inline auto prepare(auto &builder) {
        auto a = builder.get_presets();
        auto d = a.get_description();
        d.usable_rows_amount = a.rows_amount();
        d.rows_amount = snark::basic_padding(a);
        scheme pcs(protocol(d.rows_amount));
        return preprocess::process(builder.get_circuit(), a.public_table(), d, pcs, 10);
    }

    template<class Callback>
    void with_circuit(const shape &s, Callback &&fn) {
        s.check();
        if (profile_names.at(s.profile) == "limb-sstore-rollback") {
            with_rollback_circuit<field, extension>(s, std::forward<Callback>(fn));
            return;
        }
        using input = typename executor<field, GenerationStage::assignment>::input_type;
        if (s.profile != 0) {
            const auto frame = select_frame(profile_names.at(s.profile));
            zkevm_common::authenticated_call_profile options;
            options.protocol = frame.rules;
            options.opcode = frame.opcode;
            options.execution_rows = s.execution_rows;
            options.bytecode_rows = s.bytecode_rows;
            options.input_bytes = frame.fixture.result.arguments.size();
            options.return_bytes = frame.fixture.result.copied.size();
            circuit_builder<field, executor, zkevm_common::authenticated_call_profile> builder(options);
            fn(
                builder,
                [&](size challenge) {
                    input witness {};
                    using inner = typename decltype(witness.authenticated_call)::value_type;
                    witness.authenticated_call = frame_input<field, inner>(frame, challenge);
                    return witness;
                },
                [&](size challenge) {
                    auto values = frame.fixture.result.fields<field::value_type>();
                    values.insert(values.begin(), field::value_type(challenge));
                    return instance_columns {std::move(values)};
                });
            return;
        }
        circuit_builder<field, executor, size, size, size, size, size, size> b(s.execution_rows, 64, 256, 4,
                                                                               s.bytecode_rows, 16);
        fn(
            b, [](size challenge) { return stack_input<input>(challenge); },
            [](size challenge) { return instance_columns {{field::value_type(challenge)}}; });
    }
}    // namespace execution_key_test
