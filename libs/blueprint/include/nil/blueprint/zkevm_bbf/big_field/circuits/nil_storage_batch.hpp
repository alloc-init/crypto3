#pragma once

#include <numeric>
#include <vector>

#include <nil/blueprint/zkevm_bbf/types/nil_byte_policy.hpp>
#include <nil/blueprint/bbf/components/hashes/poseidon/plonk/poseidon.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/circuits/nil_storage_replacement.hpp>

namespace nil {
    namespace blueprint {
        namespace bbf {
            using nil_storage_batch_shape = std::vector<nil_storage_replacement_shape>;

            namespace zkevm_big_field {
                // The setup fixes the number, kinds and path shapes of the storage updates.
                // The verifier sees both endpoint roots followed by the ordered changes.
                template<typename FieldType, GenerationStage stage>
                class nil_storage_batch : public generic_component<FieldType, stage> {
                    using base = generic_component<FieldType, stage>;
                    using change = nil_storage_replacement<FieldType, stage>;
                    using hash = components::poseidon<FieldType, stage, nil_byte_policy>;
                    using typename base::context_type;

                public:
                    using typename base::table_params;
                    using typename base::TYPE;
                    using word = typename change::word;
                    using proof_type = typename change::proof_type;

                    struct paths {
                        proof_type account, storage;
                    };

                    struct update {
                        std::array<TYPE, 20> address;
                        word slot, before_value, after_value;
                        paths before, after;
                    };

                    struct input_type {
                        word before_root, after_root;
                        std::vector<update> updates;
                        std::vector<word> intermediate_roots;
                    };

                    static table_params get_minimal_requirements(const nil_storage_batch_shape &shape) {
                        // Reserve enough rows for the byte table on the empty-batch circuit.
                        std::size_t rows = shape.empty() ? 257 : shape.size() - 1;
                        for (const auto &step: shape) {
                            rows += change::get_minimal_requirements(step).rows;
                        }
                        return {hash::witness_columns, 1, hash::constant_columns, rows};
                    }

                    static void allocate_public_inputs(context_type &context, input_type &input,
                                                       const nil_storage_batch_shape &shape) {
                        if constexpr (stage == GenerationStage::constraints) {
                            input.updates.resize(shape.size());
                        }
                        if (input.updates.size() != shape.size()) {
                            throw std::invalid_argument("Nil storage batch count differs from verifier shape");
                        }
                        std::size_t row = 0;
                        auto append = [&](auto &bytes) {
                            for (auto &byte: bytes) {
                                context.allocate(byte, 0, row++, column_type::public_input);
                            }
                        };
                        append(input.before_root);
                        append(input.after_root);
                        for (auto &step: input.updates) {
                            append(step.address);
                            append(step.slot);
                            append(step.before_value);
                            append(step.after_value);
                        }
                    }

                    nil_storage_batch(context_type &context, input_type input,
                                      const nil_storage_batch_shape &shape) : base(context, false) {
                        const auto links = shape.empty() ? 0 : shape.size() - 1;
                        if constexpr (stage == GenerationStage::constraints) {
                            input.intermediate_roots.resize(links);
                        }
                        if (input.intermediate_roots.size() != links || input.updates.size() != shape.size()) {
                            throw std::invalid_argument(
                                "Nil storage batch needs one shared root between adjacent updates");
                        }
                        if (shape.empty()) {
                            for (std::size_t i = 0; i < 32; ++i) {
                                TYPE byte;
                                if constexpr (stage == GenerationStage::assignment) {
                                    byte = input.before_root[i];
                                }
                                this->allocate(byte, i, 0);
                                this->lookup(byte, "byte_range_table/full");
                                this->copy_constrain(byte, input.before_root[i]);
                                this->copy_constrain(byte, input.after_root[i]);
                            }
                            return;
                        }
                        for (std::size_t i = 0; i < links; ++i) {
                            for (std::size_t j = 0; j < 32; ++j) {
                                this->allocate(input.intermediate_roots[i][j], j, i);
                            }
                        }
                        std::vector<std::size_t> columns(hash::witness_columns);
                        std::iota(columns.begin(), columns.end(), 0);
                        std::size_t row = links;
                        for (std::size_t i = 0; i < shape.size(); ++i) {
                            auto &step = input.updates[i];
                            typename change::input_type single{
                                {
                                    i == 0 ? input.before_root : input.intermediate_roots[i - 1], step.before_value,
                                    std::move(step.before.account), std::move(step.before.storage)
                                },
                                {
                                    i == links ? input.after_root : input.intermediate_roots[i], step.after_value,
                                    std::move(step.after.account), std::move(step.after.storage)
                                },
                                step.address,
                                step.slot
                            };
                            const auto rows = change::get_minimal_requirements(shape[i]).rows;
                            auto inner = context.subcontext(columns, row, rows);
                            change(inner, std::move(single), shape[i]);
                            row += rows;
                        }
                    }
                };
            }
        }
    }
} // namespace nil::blueprint::bbf::zkevm_big_field
