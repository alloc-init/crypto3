#pragma once

#include <algorithm>
#include <array>
#include <map>
#include <numeric>
#include <set>
#include <stdexcept>
#include <utility>
#include <vector>

#include <nil/blueprint/zkevm_bbf/big_field/circuits/nil_body_roots.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/subcomponents/nil_execution_headers.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/subcomponents/nil_internal_refund.hpp>

namespace nil {
    namespace blueprint {
        namespace bbf {
            namespace zkevm_big_field {
                // Each native refund credits its recipient in proposal order.
                struct nil_execution_block_shape {
                    nil_execution_header_shape headers;
                    std::vector<nil_transaction_shape> forwarded;
                    std::vector<nil_state_path> refund_accounts;
                    // Existing recipients use pre-state openings. New recipients use post-state openings.
                    std::set<std::size_t> created_refunds;
                    std::map<std::size_t, nil_state_path> surviving_accounts;

                    const nil_state_path *surviving_account(std::size_t i) const {
                        auto it = surviving_accounts.find(i);
                        return it == surviving_accounts.end() ? nullptr : &it->second;
                    }

                    static constexpr nil_transaction_shape refund_record{5};

                    nil_body_shape body() const {
                        for (const auto &[index, path]: surviving_accounts) {
                            if (!created_refunds.contains(index))
                                throw std::invalid_argument("Sibling supplied for an existing Nil account");
                        }
                        if (!created_refunds.empty() && *created_refunds.rbegin() >= refund_accounts.size())
                            throw std::invalid_argument("Nil refund creation index exceeds the proposal");
                        if (forwarded.size() > 4096 || refund_accounts.size() > 4096)
                            throw std::invalid_argument("Nil proposal exceeds its transaction list limit");
                        return {
                            std::vector(refund_accounts.size(), refund_record), forwarded,
                            std::vector<nil_receipt_shape>(refund_accounts.size()), forwarded.size()
                        };
                    }
                };

                template<typename FieldType, GenerationStage stage>
                class nil_execution_block : public generic_component<FieldType, stage> {
                    using base = generic_component<FieldType, stage>;
                    using typename base::context_type;
                    using headers = nil_execution_headers<FieldType, stage>;
                    using body = nil_body_roots<FieldType, stage>;
                    using refund = nil_internal_refund<FieldType, stage>;
                    using layout = typename body::layout;

                public:
                    using typename base::table_params;
                    using typename base::TYPE;
                    using digest = typename headers::digest;
                    static constexpr std::size_t public_prefix_size = 136;

                    struct input_type {
                        digest parent_hash, block_hash, main_chain_hash, child_blocks_root;
                        std::array<TYPE, 8> parent_height;
                        typename body::records proposal_forwarded;
                        std::vector<TYPE> parent_header;
                        typename body::input_type block;
                        typename body::records proposal_refunds;
                        std::vector<typename refund::proof_type> recipient_proofs;
                        std::map<std::size_t, typename refund::proof_type> surviving_proofs;
                    };

                    static table_params get_minimal_requirements(const nil_execution_block_shape &shape) {
                        shape.headers.gas_increase();
                        auto params = body::get_minimal_requirements(shape.body());
                        std::size_t public_size =
                                public_prefix_size + shape.refund_accounts.size() * shape.refund_record.size();
                        for (const auto &tx: shape.forwarded)
                            public_size += tx.size();
                        params.rows += headers::get_rows();
                        for (std::size_t i = 0; i < shape.refund_accounts.size(); ++i)
                            params.rows += refund::get_rows(shape.refund_accounts[i], shape.created_refunds.contains(i),
                                                            shape.surviving_account(i));
                        params.rows = std::max(params.rows, public_size);
                        return params;
                    }

                    static void allocate_public_inputs(context_type &ctx, input_type &input,
                                                       const nil_execution_block_shape &shape) {
                        std::size_t row = 0;
                        auto append = [&](auto &bytes) {
                            for (auto &byte: bytes)
                                ctx.allocate(byte, 0, row++, column_type::public_input);
                        };
                        append(input.parent_hash);
                        append(input.block_hash);
                        append(input.main_chain_hash);
                        append(input.child_blocks_root);
                        append(input.parent_height);
                        if constexpr (stage == GenerationStage::constraints)
                            input.proposal_refunds.resize(shape.refund_accounts.size());
                        if (input.proposal_refunds.size() != shape.refund_accounts.size())
                            throw std::invalid_argument("Incorrect public Nil refund count");
                        for (auto &record: input.proposal_refunds) {
                            if constexpr (stage == GenerationStage::constraints)
                                record.resize(shape.refund_record.size());
                            if (record.size() != shape.refund_record.size())
                                throw std::invalid_argument("Incorrect public Nil refund size");
                            append(record);
                        }
                        if constexpr (stage == GenerationStage::constraints)
                            input.proposal_forwarded.resize(shape.forwarded.size());
                        if (input.proposal_forwarded.size() != shape.forwarded.size()) {
                            throw std::invalid_argument("Incorrect public forwarding count");
                        }
                        for (std::size_t i = 0; i < shape.forwarded.size(); ++i) {
                            auto &record = input.proposal_forwarded[i];
                            if constexpr (stage == GenerationStage::constraints)
                                record.resize(shape.forwarded[i].size());
                            if (record.size() != shape.forwarded[i].size())
                                throw std::invalid_argument("Incorrect public forwarding size");
                            append(record);
                        }
                    }

                    nil_execution_block(context_type &ctx, input_type input,
                                        const nil_execution_block_shape &shape) : base(ctx, false) {
                        const auto body_shape = shape.body();
                        const auto params = body::get_minimal_requirements(body_shape);
                        std::vector<std::size_t> columns(params.witnesses);
                        std::iota(columns.begin(), columns.end(), 0);
                        auto head_ctx = ctx.subcontext(columns, 0, headers::get_rows());
                        headers pair(head_ctx, std::move(input.parent_header), std::move(input.block.block_data),
                                     input.parent_hash,
                                     input.block_hash, shape.headers);
                        for (std::size_t i = 0; i < 32; ++i) {
                            if (shape.refund_accounts.empty())
                                this->copy_constrain(pair.parent[layout::smart_contracts_offset + i],
                                                     pair.current[layout::smart_contracts_offset + i]);
                            this->copy_constrain(pair.current[layout::receipts_offset + 32 + i],
                                                 input.child_blocks_root[i]);
                            this->copy_constrain(pair.current[layout::receipts_offset + 64 + i],
                                                 input.main_chain_hash[i]);
                        }
                        for (std::size_t i = 0; i < 8; ++i)
                            this->copy_constrain(pair.parent[i], input.parent_height[i]);
                        input.block.block_data = pair.current;
                        auto body_ctx = ctx.subcontext(columns, headers::get_rows(), params.rows);
                        body records(body_ctx, std::move(input.block), body_shape);
                        if constexpr (stage == GenerationStage::constraints)
                            input.recipient_proofs.resize(shape.refund_accounts.size());
                        if (input.recipient_proofs.size() != shape.refund_accounts.size())
                            throw std::invalid_argument("Expected one account proof per Nil refund");
                        auto state_root = layout::read(pair.parent).smart_contracts_root;
                        std::size_t row = headers::get_rows() + params.rows;
                        for (std::size_t i = 0; i < shape.refund_accounts.size(); ++i) {
                            const auto &path = shape.refund_accounts[i];
                            for (std::size_t j = 0; j < input.proposal_refunds[i].size(); ++j)
                                this->copy_constrain(records.inbound[i][j], input.proposal_refunds[i][j]);
                            const bool create = shape.created_refunds.contains(i);
                            const auto *sibling = shape.surviving_account(i);
                            const auto rows = refund::get_rows(path, create, sibling);
                            auto refund_ctx = ctx.subcontext(columns, row, rows);
                            refund transition(refund_ctx, path, std::move(input.recipient_proofs[i]), state_root,
                                              records.inbound[i], records.receipts[i], shape.headers.shard_id, create,
                                              sibling,
                                              std::move(input.surviving_proofs[i]));
                            state_root = transition.updated_root;
                            row += rows;
                        }
                        if (!shape.refund_accounts.empty()) {
                            for (std::size_t i = 0; i < state_root.size(); ++i)
                                this->copy_constrain(state_root[i], pair.current[layout::smart_contracts_offset + i]);
                        }
                        for (std::size_t i = 0; i < records.outbound.size(); ++i) {
                            for (std::size_t j = 0; j < records.outbound[i].size(); ++j) {
                                this->copy_constrain(records.outbound[i][j], input.proposal_forwarded[i][j]);
                            }
                        }
                    }
                };
            }
        }
    }
} // namespace nil::blueprint::bbf::zkevm_big_field
