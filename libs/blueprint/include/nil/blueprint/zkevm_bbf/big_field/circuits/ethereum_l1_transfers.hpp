#pragma once

#include <limits>
#include <numeric>
#include <vector>
#include <nil/blueprint/zkevm_bbf/big_field/circuits/ethereum_l1_transfer.hpp>

namespace nil {
    namespace blueprint {
        namespace bbf {
            namespace zkevm_big_field {
                // The verifier reconstructs each step's public state from one authenticated
                // parent trie, applying earlier transactions in order before reading later ones.
                template<typename Field, GenerationStage stage>
                class ethereum_l1_transfers : public generic_component<Field, stage> {
                    using base = generic_component<Field, stage>;
                    using single = ethereum_l1_settlement<Field, stage, true, true>;
                    using typename base::context_type;

                public:
                    using step_circuit = single;
                    using typename base::table_params;
                    using typename base::TYPE;
                    static constexpr bool reproducible_setup = true;

                    struct input_type {
                        std::vector<typename single::input_type> steps;
                        // An empty Paris block exposes the two identities and both state
                        // roots, with no transaction settlements or block reward.
                        std::array<std::array<TYPE, 32>, 4> empty_block{};

                        template<typename F>
                        void visit(F f) {
                            if (steps.empty()) {
                                for (auto &word: empty_block)
                                    for (auto &byte: word)
                                        f(byte);
                            }
                            for (auto &step: steps)
                                step.visit(f);
                        }
                    };

                    static table_params get_minimal_requirements(std::size_t count, bool = false) {
                        auto params = single::get_minimal_requirements();
                        if (count > std::numeric_limits<std::size_t>::max() / params.rows)
                            throw std::invalid_argument("Invalid transfer batch circuit size");
                        params.rows *= std::max(std::size_t(1), count);
                        return params;
                    }

                    static void allocate_public_inputs(context_type &ctx, input_type &data, std::size_t count,
                                                       bool = false) {
                        if constexpr (stage == GenerationStage::constraints)
                            data.steps.resize(count);
                        if (data.steps.size() != count)
                            throw std::invalid_argument("Transfer count differs from verifier setup");
                        std::size_t row = 0;
                        data.visit([&](TYPE &v) { ctx.allocate(v, 0, row++, column_type::public_input); });
                    }

                    ethereum_l1_transfers(context_type &ctx, input_type data, std::size_t count,
                                          bool public_code = false) : base(ctx, false) {
                        if (count == 0) {
                            for (std::size_t row = 0; row < 32; ++row) {
                                std::array<TYPE, 4> bytes{};
                                for (std::size_t col = 0; col < bytes.size(); ++col) {
                                    if constexpr (stage == GenerationStage::assignment)
                                        bytes[col] = data.empty_block[col][row];
                                    this->allocate(bytes[col], col, row);
                                    this->copy_constrain(bytes[col], data.empty_block[col][row]);
                                    this->lookup(bytes[col], "byte_range_table/full");
                                }
                                this->constrain(bytes[2] - bytes[3]);
                            }
                            return;
                        }
                        const auto one = single::get_minimal_requirements();
                        std::vector<std::size_t> columns(one.witnesses);
                        std::iota(columns.begin(), columns.end(), 0);
                        for (std::size_t i = 0; i < count; ++i) {
                            auto sub = ctx.subcontext(columns, i * one.rows, one.rows);
                            single(sub, std::move(data.steps.at(i)), public_code);
                        }
                    }
                };
            }
        }
    }
} // namespace nil::blueprint::bbf::zkevm_big_field
