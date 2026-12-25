#pragma once

#include <algorithm>
#include <array>
#include <numeric>
#include <span>
#include <vector>

#include <nil/blueprint/zkevm_bbf/types/nil_byte_policy.hpp>
#include <nil/blueprint/bbf/components/hashes/poseidon/plonk/poseidon.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/subcomponents/nil_trie_membership.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_block_data.hpp>

namespace nil {
    namespace blueprint {
        namespace bbf {
            namespace zkevm_big_field {
                // Public statement in order: BlockData SSZ, account address, SmartContract
                // SSZ, then (for a storage proof) raw slot key and little-endian Uint256.
                template<typename FieldType, GenerationStage stage>
                class nil_state_membership : public generic_component<FieldType, stage> {
                    using base = generic_component<FieldType, stage>;
                    using hash = components::poseidon<FieldType, stage, nil_byte_policy>;
                    using membership = nil_trie_membership<FieldType, stage>;
                    using typename base::context_type;

                public:
                    using typename base::table_params;
                    using typename base::TYPE;
                    using layout = nil_block_data_roots<TYPE>;
                    using proof_type = typename membership::proof_type;
                    static constexpr std::size_t state_root_offset = layout::smart_contracts_offset;
                    static constexpr std::size_t account_size = nil_smart_contract_layout::encoded_size;
                    static constexpr std::size_t header_rows = (layout::encoded_size + 31) / 32;
                    static constexpr std::size_t storage_root_offset = nil_smart_contract_layout::storage_root_offset;

                    struct input_type {
                        std::vector<TYPE> block_data;
                        std::array<TYPE, 20> address;
                        std::array<TYPE, account_size> account;
                        std::array<TYPE, 32> slot, value;
                        proof_type account_proof, storage_proof;
                    };

                    static std::size_t statement_size(const nil_state_membership_shape &shape) {
                        return layout::encoded_size + 20 + account_size + (shape.storage ? 64 : 0);
                    }

                    static table_params get_minimal_requirements(const nil_state_membership_shape &shape) {
                        const auto operations = header_rows + 1 + membership::get_rows(shape.account, account_size) +
                                                (shape.storage ? membership::get_rows(*shape.storage, 32) : 0);
                        return {
                            hash::witness_columns, 1, hash::constant_columns,
                            std::max(operations, statement_size(shape))
                        };
                    }

                    static void allocate_public_inputs(context_type &context, input_type &input,
                                                       const nil_state_membership_shape &shape) {
                        if constexpr (stage == GenerationStage::constraints) {
                            input.block_data.resize(layout::encoded_size);
                        }
                        layout::check_size(input.block_data.size());
                        std::size_t row = 0;
                        auto append = [&](auto &bytes) {
                            for (auto &byte: bytes) {
                                context.allocate(byte, 0, row++, column_type::public_input);
                            }
                        };
                        append(input.block_data);
                        append(input.address);
                        append(input.account);
                        if (shape.storage) {
                            append(input.slot);
                            append(input.value);
                        }
                    }

                    nil_state_membership(context_type &context, input_type input,
                                         const nil_state_membership_shape &shape) : base(context, false) {
                        for (std::size_t i = 0; i < input.block_data.size(); ++i) {
                            TYPE byte;
                            if constexpr (stage == GenerationStage::assignment) {
                                byte = input.block_data[i];
                            }
                            this->allocate(byte, i % 32, i / 32);
                            this->copy_constrain(byte, input.block_data[i]);
                            this->lookup(byte, "byte_range_table/full");
                            if (i >= layout::gas_price_offset_position && i < layout::gas_price_offset_position + 4) {
                                this->constrain(
                                    byte - layout::gas_price_offset_bytes[i - layout::gas_price_offset_position]);
                            }
                        }
                        std::array<TYPE, 32> account_key;
                        TYPE zero;
                        this->allocate(zero, 0, header_rows);
                        this->constrain(zero);
                        account_key.fill(zero);
                        std::copy(input.address.begin(), input.address.end(), account_key.begin() + 12);
                        for (std::size_t j = 0; j < input.address.size(); ++j) {
                            this->copy_constrain(input.address[j], input.account[j]);
                        }
                        TYPE initialised;
                        if constexpr (stage == GenerationStage::assignment) {
                            initialised = input.account[20];
                        }
                        this->allocate(initialised, 1, header_rows);
                        this->copy_constrain(initialised, input.account[20]);
                        this->constrain(initialised * (initialised - 1));
                        std::vector<std::size_t> columns(hash::witness_columns);
                        std::iota(columns.begin(), columns.end(), 0);
                        const auto account_rows = membership::get_rows(shape.account, account_size);
                        auto contract_context = context.subcontext(columns, header_rows + 1, account_rows);
                        membership(contract_context, shape.account, std::move(input.account_proof),
                                   std::span<const TYPE>(input.block_data).template subspan<state_root_offset, 32>(),
                                   account_key,
                                   input.account);
                        if (shape.storage) {
                            auto storage_context = context.subcontext(columns, header_rows + 1 + account_rows,
                                                                      membership::get_rows(*shape.storage, 32));
                            membership(storage_context, *shape.storage, std::move(input.storage_proof),
                                       std::span(input.account).template subspan<storage_root_offset, 32>(), input.slot,
                                       input.value);
                        } else if (!input.storage_proof.empty()) {
                            throw std::invalid_argument(
                                "Nil account-only statement includes an unexpected storage proof");
                        }
                    }
                };
            }
        }
    }
} // namespace nil::blueprint::bbf::zkevm_big_field
