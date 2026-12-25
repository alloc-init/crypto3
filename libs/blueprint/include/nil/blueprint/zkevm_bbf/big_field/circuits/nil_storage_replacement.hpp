#pragma once

#include <algorithm>
#include <array>
#include <numeric>
#include <span>
#include <vector>

#include <nil/blueprint/zkevm_bbf/types/nil_byte_policy.hpp>
#include <nil/blueprint/bbf/components/hashes/poseidon/plonk/poseidon.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/circuits/nil_state_membership.hpp>

namespace nil {
    namespace blueprint {
        namespace bbf {
            enum class nil_storage_update_kind { replace, insert_first, delete_last };

            struct nil_storage_replacement_shape {
                nil_state_path account, storage;
                // The verification key fixes presence on each side, including for a
                // materialized zero. The public value of an absent slot is always zero.
                nil_storage_update_kind kind = nil_storage_update_kind::replace;
            };
        }
    }
} // namespace nil::blueprint::bbf

namespace nil {
    namespace blueprint {
        namespace bbf {
            namespace zkevm_big_field {
                // Update storage in an existing Nil SmartContract, preserving all other
                // account fields and all sibling subtrees along the authenticated paths.
                template<typename FieldType, GenerationStage stage>
                class nil_storage_replacement : public generic_component<FieldType, stage> {
                    using base = generic_component<FieldType, stage>;
                    using hash = components::poseidon<FieldType, stage, nil_byte_policy>;
                    using membership = nil_trie_membership<FieldType, stage>;
                    using state = nil_state_membership<FieldType, stage>;
                    using typename base::context_type;

                public:
                    using typename base::table_params;
                    using typename base::TYPE;
                    using proof_type = typename membership::proof_type;
                    using word = std::array<TYPE, 32>;
                    static constexpr auto account_size = state::account_size;
                    static constexpr auto storage_root_offset = state::storage_root_offset;
                    static constexpr std::size_t before_root_offset = 0, after_root_offset = 32, address_offset = 64,
                            slot_offset = 84, before_value_offset = 116, after_value_offset = 148,
                            statement_size = 180;

                    struct endpoint {
                        word root, value;
                        proof_type account_proof, storage_proof;
                    };

                    struct input_type {
                        endpoint before, after;
                        std::array<TYPE, 20> address;
                        word slot;
                    };

                    static table_params get_minimal_requirements(const nil_storage_replacement_shape &shape) {
                        const auto trace_rows = storage_rows(shape);
                        const auto operations = 1 + 2 * (account_rows + membership::get_rows(
                                                             shape.account, account_size)) +
                                                trace_rows * (shape.kind == nil_storage_update_kind::replace ? 2 : 1);
                        return {hash::witness_columns, 1, hash::constant_columns, std::max(operations, statement_size)};
                    }

                    static void allocate_public_inputs(context_type &context, input_type &input,
                                                       const nil_storage_replacement_shape &) {
                        std::size_t row = 0;
                        auto append = [&](auto &bytes) {
                            for (auto &byte: bytes) {
                                context.allocate(byte, 0, row++, column_type::public_input);
                            }
                        };
                        append(input.before.root);
                        append(input.after.root);
                        append(input.address);
                        append(input.slot);
                        append(input.before.value);
                        append(input.after.value);
                    }

                    nil_storage_replacement(context_type &context, input_type input,
                                            const nil_storage_replacement_shape &shape) : base(context, false) {
                        const auto account_trace_rows = membership::get_rows(shape.account, account_size);
                        const auto storage_trace_rows = storage_rows(shape);
                        word account_key;
                        TYPE zero;
                        this->allocate(zero, 0, 0);
                        this->constrain(zero);
                        account_key.fill(zero);
                        std::copy(input.address.begin(), input.address.end(), account_key.begin() + 12);
                        std::vector<std::size_t> columns(hash::witness_columns);
                        std::iota(columns.begin(), columns.end(), 0);

                        struct verified_paths {
                            proof_type account, storage;
                        };
                        std::size_t row = 1;
                        auto authenticate = [&](endpoint &side, bool empty_storage) -> verified_paths {
                            std::array<TYPE, account_size> record;
                            const auto leaf_offset = shape.account.nodes.back().payload_offset();
                            if constexpr (stage == GenerationStage::assignment) {
                                if (side.account_proof.size() != shape.account.nodes.size() ||
                                    side.account_proof.back().size() != leaf_offset + account_size) {
                                    throw std::invalid_argument("Nil replacement expects an existing account leaf");
                                }
                                std::copy_n(side.account_proof.back().begin() + leaf_offset, account_size,
                                            record.begin());
                            }
                            for (std::size_t i = 0; i < account_size; ++i) {
                                this->allocate(record[i], i % 32, row + i / 32);
                            }
                            row += account_rows;
                            for (std::size_t j = 0; j < input.address.size(); ++j) {
                                this->copy_constrain(record[j], input.address[j]);
                            }
                            this->constrain(record[20] * (record[20] - 1));
                            auto account_context = context.subcontext(columns, row, account_trace_rows);
                            membership account(account_context, shape.account, std::move(side.account_proof), side.root,
                                               account_key, record);
                            row += account_trace_rows;
                            const auto storage_root = std::span(record).template subspan<storage_root_offset, 32>();
                            if (empty_storage) {
                                if (!side.storage_proof.empty()) {
                                    throw std::invalid_argument("Nil empty storage trie has no proof nodes");
                                }
                                for (std::size_t j = 0; j < 32; ++j) {
                                    this->copy_constrain(storage_root[j], zero);
                                    this->copy_constrain(side.value[j], zero);
                                }
                                return {std::move(account.nodes), {}};
                            }
                            auto storage_context = context.subcontext(columns, row, storage_trace_rows);
                            membership storage(storage_context, shape.storage, std::move(side.storage_proof),
                                               storage_root,
                                               input.slot, side.value);
                            row += storage_trace_rows;
                            return {std::move(account.nodes), std::move(storage.nodes)};
                        };

                        const auto before = authenticate(input.before,
                                                         shape.kind == nil_storage_update_kind::insert_first);
                        const auto after = authenticate(input.after,
                                                        shape.kind == nil_storage_update_kind::delete_last);
                        preserve_path(shape.account, before.account, after.account, storage_root_offset);
                        if (shape.kind == nil_storage_update_kind::replace) {
                            preserve_path(shape.storage, before.storage, after.storage, 0);
                        }
                    }

                private:
                    static constexpr std::size_t account_rows = (account_size + 31) / 32;

                    static std::size_t storage_rows(const nil_storage_replacement_shape &shape) {
                        const auto rows = membership::get_rows(shape.storage, 32);
                        switch (shape.kind) {
                            case nil_storage_update_kind::replace:
                                return rows;
                            case nil_storage_update_kind::insert_first:
                            case nil_storage_update_kind::delete_last:
                                // A valid one-node membership path is a leaf covering the entire key.
                                if (shape.storage.nodes.size() == 1)
                                    return rows;
                                throw std::invalid_argument("Nil first/last storage update requires a singleton leaf");
                        }
                        throw std::invalid_argument("Unknown Nil storage update kind");
                    }

                    // A selected child reference or terminal 32-byte field can change. Copy
                    // every other encoded byte, including sibling hashes and SSZ account data.
                    void preserve_path(const nil_state_path &shape, const proof_type &before, const proof_type &after,
                                       std::size_t field_offset) {
                        for (std::size_t i = 0; i < shape.nodes.size(); ++i) {
                            const auto &node = shape.nodes[i];
                            const auto first = node.payload_offset() + (node.type == nil_state_path::kind::leaf ?
                                                                            field_offset :
                                                                            0);
                            for (std::size_t j = 0; j < before[i].size(); ++j) {
                                if (j < first || j >= first + 32) {
                                    this->copy_constrain(before[i][j], after[i][j]);
                                }
                            }
                        }
                    }
                };
            }
        }
    }
} // namespace nil::blueprint::bbf::zkevm_big_field
