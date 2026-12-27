#pragma once

#include <bit>
#include <optional>
#include <stdexcept>
#include <vector>

#include <nil/crypto3/algebra/fields/arithmetic_params/babybear.hpp>
#include <nil/crypto3/algebra/fields/babybear/base_field.hpp>
#include <nil/crypto3/hash/keccak.hpp>
#include <nil/crypto3/math/polynomial/types/polymorphic_polynomial_dfs.hpp>
#include <nil/crypto3/zk/commitments/polynomial/lpc.hpp>
#include <nil/crypto3/zk/snark/systems/plonk/placeholder/params.hpp>
#include <nil/crypto3/zk/snark/systems/plonk/placeholder/preprocessor.hpp>
#include <nil/blueprint/bbf/circuit_builder.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/circuits/zkevm.hpp>

namespace nil {
    namespace blueprint {
        namespace bbf {
            namespace babybear_execution {
                namespace snark = nil::crypto3::zk::snark;
                namespace commitments = nil::crypto3::zk::commitments;
                using field = nil::crypto3::algebra::fields::babybear;
                using extension = nil::crypto3::algebra::fields::babybear_fp8;
                using hash = nil::crypto3::hashes::keccak_1600<256>;
                using lpc = commitments::list_polynomial_commitment<extension,
                    commitments::list_polynomial_commitment_params<hash, hash, 2>>;
                using scheme = commitments::lpc_commitment_scheme<lpc, nil::crypto3::math::polymorphic_polynomial_dfs<
                    extension>>;
                using params = snark::placeholder_params<snark::placeholder_circuit_params<field>, scheme>;
                using preprocessor = snark::placeholder_public_preprocessor<field, params>;
                using input = zkevm_small_field::zkevm<field, GenerationStage::assignment>::input_type;
                using public_columns = std::vector<std::vector<extension::value_type>>;

                struct setup_options {
                    std::size_t execution_rows = 256, copy_events = 4;
                    std::size_t rw8_instances = 3, rw256_instances = 2, exponentiations = 4;
                    std::size_t bytecode_rows = 640, state_rows = 16, exponentiation_steps = 0, rw_rows = 0;
                    zkevm_small_field::call_frame_limits calls{};
                    std::size_t runtime_keccak_blocks = 0;
                    zkevm_small_field::execution_block_options block{};
                    zkevm_small_field::storage_proof_mode storage = zkevm_small_field::storage_proof_mode::disabled;

                    struct authenticated_code {
                        std::size_t keccak_blocks = 1, bytecodes = 2;
                    };

                    std::optional<authenticated_code> code;
                    std::optional<std::size_t> root_calldata_bytes;
                };

                inline auto protocol(std::size_t rows) {
                    if (!std::has_single_bit(rows))
                        throw std::invalid_argument("Invalid BabyBear execution domain");
                    return lpc::fri_type::params_type(1, std::bit_width(rows) - 1, 192, 2, false, 0);
                }

                template<template<typename, GenerationStage> class Circuit, typename Callback, typename... Args>
                void visit(Callback &&callback, const Args &... args) {
                    circuit_builder<field, Circuit, Args...> builder(args...);
                    // Use the executor's own public statement allocator for this precise shape.
                    // Its validation and row order include optional headers, storage, logs and child outcomes.
                    auto public_inputs = [&](input statement) -> public_columns {
                        auto a = builder.get_presets();
                        context<field, GenerationStage::assignment> ctx(a, a.rows_amount(), 0);
                        Circuit<field, GenerationStage::assignment>::allocate_public_inputs(ctx, statement, args...);
                        public_columns out;
                        for (std::size_t col = 0; col < a.public_inputs_amount(); ++col) {
                            const auto &v = a.public_input(col);
                            out.emplace_back(v.begin(), v.end());
                        }
                        return out;
                    };
                    callback(builder, public_inputs);
                }

                // Options are trusted deployment configuration. The circuit validates their
                // supported combinations, including the authenticated-code requirements.
                template<typename Callback>
                void with_circuit(const setup_options &o, Callback &&callback) {
                    if (o.code) {
                        visit<zkevm_small_field::zkevm_with_authenticated_bytecode>(
                            callback, o.execution_rows, o.copy_events, o.rw8_instances, o.rw256_instances,
                            o.exponentiations,
                            o.bytecode_rows, o.state_rows, o.code->keccak_blocks, o.code->bytecodes,
                            o.exponentiation_steps,
                            o.rw_rows, o.calls, o.runtime_keccak_blocks, o.block, o.storage, o.root_calldata_bytes);
                    } else {
                        if (o.root_calldata_bytes)
                            throw std::invalid_argument("Public root entry requires authenticated code");
                        visit<zkevm_small_field::zkevm>(callback, o.execution_rows, o.copy_events, o.rw8_instances,
                                                        o.rw256_instances, o.exponentiations, o.bytecode_rows,
                                                        o.state_rows,
                                                        o.exponentiation_steps, o.rw_rows, o.calls,
                                                        o.runtime_keccak_blocks,
                                                        o.block, o.storage);
                    }
                }

                inline preprocessor::preprocessed_data_type prepare(auto &builder) {
                    auto a = builder.get_presets();
                    auto d = a.get_description();
                    d.usable_rows_amount = a.rows_amount();
                    d.rows_amount = snark::basic_padding(a);
                    scheme pcs(protocol(d.rows_amount));
                    return preprocessor::process(builder.get_circuit(), a.public_table(), d, pcs, 10);
                }
            }
        }
    }
} // namespace nil::blueprint::bbf::babybear_execution
