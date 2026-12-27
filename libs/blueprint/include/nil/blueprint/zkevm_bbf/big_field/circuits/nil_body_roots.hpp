#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <numeric>
#include <span>
#include <stdexcept>
#include <type_traits>
#include <vector>

#include <nil/blueprint/zkevm_bbf/types/nil_byte_policy.hpp>
#include <nil/blueprint/bbf/components/hashes/poseidon/plonk/poseidon.hpp>
#include <nil/blueprint/bbf/generic.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/subcomponents/nil_receipt_bloom.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/subcomponents/nil_receipt_summary.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_block_data.hpp>
#include <nil/blueprint/zkevm_bbf/types/mpt_policies.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_receipt_ssz.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_transaction_ssz.hpp>

namespace nil {
    namespace blueprint {
        namespace bbf {
            namespace zkevm_big_field {
                // Lengths are part of the circuit description. Index keys and all node offsets
                // are therefore fixed when the verifier key is constructed.
                struct nil_body_shape {
                    std::vector<nil_transaction_shape> inbound, outbound;
                    std::vector<nil_receipt_shape> receipts;
                    std::size_t topology_outbound_count = 0;
                };

                template<typename FieldType, GenerationStage stage>
                class nil_body_roots : public generic_component<FieldType, stage> {
                    static_assert(std::is_same_v<FieldType, nil_byte_policy::field_type>);
                    using base = generic_component<FieldType, stage>;
                    using poseidon = components::poseidon<FieldType, stage, nil_byte_policy>;
                    using receipt_summary = nil_receipt_summary<FieldType, stage>;
                    using receipt_bloom = nil_receipt_bloom<FieldType, stage>;
                    using typename base::context_type;

                public:
                    using typename base::table_params;
                    using typename base::TYPE;
                    using records = std::vector<std::vector<TYPE>>;
                    using layout = nil_block_data_roots<TYPE>;

                    struct input_type {
                        std::vector<TYPE> block_data;
                        records inbound, outbound, receipts;
                    };

                    // These are the byte cells that another component must bind to its records.
                    records inbound, outbound, receipts;

                private:
                    using digest = std::array<TYPE, 32>;

                    struct circuit_policy : mpt::nil_ordered_encoding<TYPE> {
                        context_type &context;
                        std::size_t &row;

                        digest hash(std::span<const TYPE> bytes) const {
                            std::vector<std::size_t> columns(poseidon::witness_columns);
                            std::iota(columns.begin(), columns.end(), 0);
                            const auto used = poseidon::get_rows(bytes.size());
                            auto hash_context = context.subcontext(columns, row, used);
                            row += used;
                            return poseidon(hash_context, bytes).digest;
                        }
                    };

                    template<typename Shape>
                    static std::vector<std::size_t> lengths(const std::vector<Shape> &shapes) {
                        std::vector<std::size_t> result;
                        result.reserve(shapes.size());
                        for (const auto &shape: shapes) {
                            result.push_back(shape.size());
                        }
                        return result;
                    }

                    static std::size_t body_rows(const std::vector<std::size_t> &lengths) {
                        std::size_t rows = 0;
                        for (auto size: lengths) {
                            mpt::nil_trie_detail::check_leaf_size(size);
                            rows += (size + 31) / 32;
                        }
                        mpt::nil_trie_detail::visit_hash_sizes(lengths,
                                                               [&](std::size_t size) {
                                                                   rows += poseidon::get_rows(size);
                                                               });
                        return rows;
                    }

                    void constrain_tree(records &data, const std::vector<std::size_t> &lengths, const digest &expected,
                                        const circuit_policy &policy) {
                        if constexpr (stage == GenerationStage::constraints) {
                            data.resize(lengths.size());
                        }
                        if (data.size() != lengths.size()) {
                            throw std::invalid_argument("Nil trie record count differs from circuit shape");
                        }
                        for (std::size_t i = 0; i < data.size(); ++i) {
                            if constexpr (stage == GenerationStage::constraints) {
                                data[i].resize(lengths[i]);
                            }
                            if (data[i].size() != lengths[i]) {
                                throw std::invalid_argument("Nil trie record size differs from circuit shape");
                            }
                            for (std::size_t j = 0; j < data[i].size(); ++j) {
                                this->allocate(data[i][j], j % 32, policy.row + j / 32);
                                this->lookup(data[i][j], "byte_range_table/full");
                            }
                            policy.row += (lengths[i] + 31) / 32;
                        }
                        const auto root = mpt::ordered_trie_root(data, policy);
                        if constexpr (stage == GenerationStage::constraints) {
                            using var = typename TYPE::variable_type;
                            for (std::size_t i = 0; i < root.size(); ++i) {
                                // Inline roots may contain both fixed framing and witnessed bytes.
                                if (crypto3::zk::snark::expression_is_variable_visitor<var>::is_var(root[i])) {
                                    this->copy_constrain(root[i], expected[i]);
                                } else {
                                    this->constrain(expected[i] - root[i]);
                                }
                            }
                        }
                    }

                    template<typename Shape>
                    void constrain_encoding(const records &data, const std::vector<Shape> &shapes) {
                        for (std::size_t i = 0; i < shapes.size(); ++i) {
                            shapes[i].for_fixed_bytes(
                                [&](std::size_t pos, std::uint8_t expected) {
                                    this->constrain(data[i][pos] - expected);
                                });
                        }
                    }

                public:
                    static table_params get_minimal_requirements(const nil_body_shape &shape) {
                        if (shape.inbound.size() != shape.receipts.size()) {
                            throw std::invalid_argument("Nil requires one receipt per inbound transaction");
                        }
                        if (shape.topology_outbound_count > shape.outbound.size()) {
                            throw std::invalid_argument("Topology suffix exceeds outbound transaction count");
                        }
                        std::size_t rows = layout::encoded_size + body_rows(lengths(shape.inbound)) +
                                           body_rows(lengths(shape.outbound)) + body_rows(lengths(shape.receipts));
                        std::size_t bloom_preimages = 0;
                        for (std::size_t i = 0; i < shape.inbound.size(); ++i) {
                            rows += poseidon::get_rows(shape.inbound[i].hash_size());
                            for (const auto &log: shape.receipts[i].logs) {
                                rows += poseidon::get_rows(20) + log.topic_count * poseidon::get_rows(32);
                                bloom_preimages += 1 + log.topic_count;
                            }
                        }
                        return {
                            poseidon::witness_columns, 1, poseidon::constant_columns,
                            rows + receipt_summary::get_rows(shape.receipts.size()) +
                            receipt_bloom::get_rows(shape.receipts.size(), bloom_preimages)
                        };
                    }

                    static void allocate_public_inputs(context_type &context, input_type &input,
                                                       const nil_body_shape &) {
                        if constexpr (stage == GenerationStage::constraints) {
                            input.block_data.resize(layout::encoded_size);
                        }
                        layout::check_size(input.block_data.size());
                        for (std::size_t i = 0; i < input.block_data.size(); ++i) {
                            context.allocate(input.block_data[i], 0, i, column_type::public_input);
                        }
                    }

                    nil_body_roots(context_type &context, input_type input,
                                   const nil_body_shape &shape) : base(context, false),
                                                                  inbound(std::move(input.inbound)),
                                                                  outbound(std::move(input.outbound)),
                                                                  receipts(std::move(input.receipts)) {
                        layout::check_size(input.block_data.size());
                        for (std::size_t i = 0; i < input.block_data.size(); ++i) {
                            TYPE byte;
                            if constexpr (stage == GenerationStage::assignment) {
                                byte = input.block_data[i];
                            }
                            this->allocate(byte, 0, i);
                            this->copy_constrain(byte, input.block_data[i]);
                            input.block_data[i] = byte;
                            this->lookup(byte, "byte_range_table/full");
                            if (i >= layout::receipts_offset - 8 && i < layout::receipts_offset) {
                                const auto shift = 8 * (i - (layout::receipts_offset - 8));
                                this->constrain(
                                    byte - ((static_cast<std::uint64_t>(shape.outbound.size()) >> shift) & 255));
                            }
                            if (i >= layout::gas_price_offset_position && i < layout::gas_price_offset_position + 4) {
                                const auto shift = 8 * (i - layout::gas_price_offset_position);
                                this->constrain(byte - ((layout::gas_price_start >> shift) & 255));
                            }
                        }
                        const auto roots = layout::read(input.block_data);
                        std::size_t row = layout::encoded_size;
                        const circuit_policy policy{{}, context, row};
                        constrain_tree(inbound, lengths(shape.inbound), roots.in_transactions_root, policy);
                        constrain_tree(outbound, lengths(shape.outbound), roots.out_transactions_root, policy);
                        constrain_tree(receipts, lengths(shape.receipts), roots.receipts_root, policy);
                        constrain_encoding(inbound, shape.inbound);
                        constrain_encoding(outbound, shape.outbound);
                        constrain_encoding(receipts, shape.receipts);
                        std::vector<std::vector<digest>> log_hashes(receipts.size());
                        std::size_t bloom_preimages = 0;
                        for (std::size_t i = 0; i < inbound.size(); ++i) {
                            const auto preimage = shape.inbound[i].template hash_preimage<TYPE>(inbound[i]);
                            const auto id = policy.hash(preimage);
                            // Transaction.Hash replaces the first two digest bytes with To.ShardId().
                            for (std::size_t j = 0; j < id.size(); ++j) {
                                this->copy_constrain(receipts[i][nil_receipt_layout::txn_hash_offset + j],
                                                     j < 2 ? inbound[i][nil_transaction_shape::to_offset + j] : id[j]);
                            }
                            const auto &success = receipts[i][nil_receipt_shape::success_offset];
                            this->constrain(success * (success - 1));
                            shape.receipts[i].template bloom_preimages<TYPE>(
                                receipts[i], [&](auto bytes) { log_hashes[i].push_back(policy.hash(bytes)); });
                            bloom_preimages += log_hashes[i].size();
                        }
                        std::vector<std::size_t> columns(receipt_summary::witness_columns);
                        std::iota(columns.begin(), columns.end(), 0);
                        auto receipt_context = context.subcontext(columns, row,
                                                                  receipt_summary::get_rows(receipts.size()));
                        receipt_summary(receipt_context, receipts, input.block_data,
                                        outbound.size() - shape.topology_outbound_count);
                        row += receipt_summary::get_rows(receipts.size());
                        columns.resize(receipt_bloom::witness_columns);
                        auto bloom_context =
                                context.subcontext(columns, row,
                                                   receipt_bloom::get_rows(receipts.size(), bloom_preimages));
                        receipt_bloom(bloom_context, receipts, log_hashes);
                    }
                };
            }
        }
    }
} // namespace nil::blueprint::bbf::zkevm_big_field
