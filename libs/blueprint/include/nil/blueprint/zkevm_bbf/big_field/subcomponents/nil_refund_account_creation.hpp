#pragma once

#include <nil/crypto3/hash/algorithm/hash.hpp>
#include <nil/crypto3/hash/poseidon.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_byte_policy.hpp>
#include <nil/blueprint/bbf/components/hashes/poseidon/plonk/poseidon.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/subcomponents/nil_trie_membership.hpp>

namespace nil::blueprint::bbf::zkevm_big_field {
    // Undo an insertion on the authenticated post-state. Either the leaf filled
    // a vacant branch slot, or it split a compact path and introduced a two-child branch.
    template<typename Field, GenerationStage stage>
    class nil_refund_account_creation : public generic_component<Field, stage> {
        using base = generic_component<Field, stage>;
        using membership = nil_trie_membership<Field, stage>;
        using hash = components::poseidon<Field, stage, nil_byte_policy>;
        using kind = nil_state_path::kind;
        using typename base::context_type;
        using typename base::TYPE;
        static constexpr auto account_size = nil_smart_contract_layout::encoded_size;
        static constexpr auto account_rows = (account_size + 31) / 32;

        struct collapse {
            std::size_t index, depth;
            nil_state_path_node previous;
        };

        // Locate the old compact node in the after-path. Merge any extension
        // above the new branch and any compact segment in the surviving child.
        static collapse split_node(const nil_state_path &path, const nil_state_path &sibling) {
            sibling.validate(account_size);
            const auto branch_index = path.nodes.size() - 2;
            if (sibling.nodes.size() <= branch_index + 1)
                throw std::invalid_argument("Incomplete Nil sibling opening");
            for (std::size_t i = 0; i <= branch_index; ++i) {
                const auto &a = path.nodes[i];
                const auto &b = sibling.nodes[i];
                if (a.type != b.type || a.nibbles != b.nibbles || a.children != b.children ||
                    (a.type == kind::branch && ((a.slot == b.slot) != (i < branch_index)))) {
                    throw std::invalid_argument("Nil sibling opening must diverge at the new branch");
                }
            }
            const auto &tip = sibling.nodes[branch_index + 1];
            const bool merge_extension = branch_index && path.nodes[branch_index - 1].type == kind::extension;
            const auto index = branch_index - merge_extension;
            std::size_t depth = 0;
            for (std::size_t i = 0; i < index; ++i) {
                depth += path.nodes[i].type == kind::branch ? 1 : path.nodes[i].nibbles;
            }
            const auto length =
                (merge_extension ? path.nodes[index].nibbles : 0) + 1 + (tip.type == kind::branch ? 0 : tip.nibbles);
            return {index, depth, {tip.type == kind::leaf ? kind::leaf : kind::extension, length}};
        }

    public:
        using proof_type = typename membership::proof_type;
        using word = std::array<TYPE, 32>;
        word updated_root;

        static std::size_t get_rows(const nil_state_path &path, const nil_state_path *sibling) {
            std::size_t rows = 1 + membership::get_rows(path, account_size);
            if (path.nodes.size() == 1) {
                if (sibling)
                    throw std::invalid_argument("Unexpected sibling for an empty Nil account trie");
                return rows;
            }
            const auto branch_index = path.nodes.size() - 2;
            const auto &branch = path.nodes[branch_index];
            if (branch.type != kind::branch)
                throw std::invalid_argument("New Nil account must be a branch child");
            std::size_t ancestors = branch_index;
            if (std::popcount(branch.children) > 2) {
                if (sibling)
                    throw std::invalid_argument("Unexpected sibling for a preexisting Nil branch");
                rows += hash::get_rows(branch.encoded_size(account_size) - 32);
            } else {
                if (!sibling)
                    throw std::invalid_argument("A new two-child Nil branch requires its surviving sibling opening");
                const auto compact = split_node(path, *sibling);
                ancestors = compact.index;
                rows += account_rows + membership::get_rows(*sibling, account_size) + compact.previous.nibbles / 2 +
                        hash::get_rows(compact.previous.encoded_size(account_size));
            }
            for (std::size_t i = 0; i < ancestors; ++i)
                rows += hash::get_rows(path.nodes[i].encoded_size(account_size));
            return rows;
        }

        nil_refund_account_creation(context_type &ctx, const nil_state_path &path, proof_type proof,
                                    const nil_state_path *sibling, proof_type sibling_proof, const word &before,
                                    const word &key, const std::array<TYPE, account_size> &record, const TYPE &zero) :
            base(ctx, false) {
            get_rows(path, sibling);
            if constexpr (stage == GenerationStage::assignment) {
                if (proof.size() != path.nodes.size())
                    throw std::invalid_argument("Invalid new account opening");
                std::vector<std::uint8_t> bytes;
                for (const auto &cell : proof.front())
                    bytes.push_back(static_cast<std::uint8_t>(cell.to_integral()));
                using hash_type = crypto3::hashes::poseidon<nil_byte_policy>;
                const hash_type::digest_type digest = crypto3::hash<hash_type>(bytes);
                std::copy(digest.begin(), digest.end(), updated_root.begin());
            }
            for (std::size_t i = 0; i < 32; ++i)
                this->allocate(updated_root[i], i, 0);
            std::vector<std::size_t> columns(hash::witness_columns);
            std::iota(columns.begin(), columns.end(), 0);
            std::size_t row = 1;
            auto next_context = [&](std::size_t n) {
                auto result = ctx.subcontext(columns, row, n);
                row += n;
                return result;
            };
            auto path_ctx = next_context(membership::get_rows(path, account_size));
            membership opened(path_ctx, path, std::move(proof), updated_root, key, record);
            if (path.nodes.size() == 1) {
                for (const auto &byte : before)
                    this->copy_constrain(byte, zero);
                return;
            }

            const auto branch_index = path.nodes.size() - 2;
            auto branch = path.nodes[branch_index];
            const auto &after_branch = opened.nodes[branch_index];
            std::vector<TYPE> bytes;
            std::size_t ancestors = branch_index;
            if (!sibling) {
                // Compact SSZ offsets change when an occupied child is removed.
                // All other child references are identical in the two states.
                const auto start = branch.payload_offset();
                branch.children &= ~(1u << branch.slot);
                const auto prefix = branch.header();
                bytes.assign(prefix.begin(), prefix.end());
                bytes.insert(bytes.end(), after_branch.begin() + prefix.size(), after_branch.begin() + start);
                bytes.insert(bytes.end(), after_branch.begin() + start + 32, after_branch.end());
            } else {
                std::array<TYPE, account_size> preserved {};
                if constexpr (stage == GenerationStage::assignment) {
                    if (sibling_proof.size() != sibling->nodes.size() || sibling_proof.back().size() < account_size)
                        throw std::invalid_argument("Invalid surviving Nil account opening");
                    std::copy_n(sibling_proof.back().end() - account_size, account_size, preserved.begin());
                }
                for (std::size_t i = 0; i < account_size; ++i)
                    this->allocate(preserved[i], i % 32, row + i / 32);
                row += account_rows;
                word sibling_key;
                sibling_key.fill(zero);
                std::copy_n(preserved.begin(), 20, sibling_key.begin() + 12);
                auto sibling_ctx = next_context(membership::get_rows(*sibling, account_size));
                membership retained(sibling_ctx, *sibling, std::move(sibling_proof), updated_root, sibling_key,
                                    preserved);
                // Both openings reach this exact common branch, entering different occupied slots.
                for (std::size_t i = 0; i <= branch_index; ++i) {
                    for (std::size_t j = 0; j < opened.nodes[i].size(); ++j)
                        this->copy_constrain(opened.nodes[i][j], retained.nodes[i][j]);
                }

                const auto compact = split_node(path, *sibling);
                ancestors = compact.index;
                const auto header = compact.previous.header();
                bytes.assign(header.begin(), header.end());
                auto digit = compact.depth;
                const auto end = digit + compact.previous.nibbles;
                bytes.push_back(compact.previous.nibbles % 2 ? retained.key_nibbles[digit++] : zero);
                while (digit < end) {
                    TYPE high {}, low {}, packed {};
                    const auto &hi = retained.key_nibbles[digit++];
                    const auto &lo = retained.key_nibbles[digit++];
                    if constexpr (stage == GenerationStage::assignment) {
                        high = hi;
                        low = lo;
                        packed = high * 16 + low;
                    }
                    this->allocate(high, 0, row);
                    this->allocate(low, 1, row);
                    this->allocate(packed, 2, row++);
                    this->copy_constrain(high, hi);
                    this->copy_constrain(low, lo);
                    this->constrain(packed - high * 16 - low);
                    bytes.push_back(packed);
                }
                const auto &tip = sibling->nodes[branch_index + 1];
                if (tip.type == kind::leaf) {
                    bytes.insert(bytes.end(), preserved.begin(), preserved.end());
                } else if (tip.type == kind::extension) {
                    const auto &node = retained.nodes[branch_index + 1];
                    bytes.insert(bytes.end(), node.begin() + tip.payload_offset(), node.end());
                } else {
                    const auto start = sibling->nodes[branch_index].payload_offset();
                    bytes.insert(bytes.end(), after_branch.begin() + start, after_branch.begin() + start + 32);
                }
            }
            auto compress = [&](const std::vector<TYPE> &node) {
                auto hash_ctx = next_context(hash::get_rows(node.size()));
                return hash(hash_ctx, node).digest;
            };
            auto previous = compress(bytes);
            for (std::size_t i = ancestors; i-- > 0;) {
                auto &ancestor = opened.nodes[i];
                std::copy(previous.begin(), previous.end(), ancestor.begin() + path.nodes[i].payload_offset());
                previous = compress(ancestor);
            }
            for (std::size_t i = 0; i < 32; ++i)
                this->copy_constrain(previous[i], before[i]);
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_big_field
