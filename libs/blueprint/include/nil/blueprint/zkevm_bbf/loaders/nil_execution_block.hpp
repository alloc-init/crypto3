#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <span>
#include <set>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include <nil/crypto3/hash/poseidon.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_byte_policy.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/circuits/nil_execution_block.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/nil_evmpp_entry.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_block_hash.hpp>
#include <nil/blueprint/zkevm_bbf/types/mpt_policies.hpp>

namespace nil::blueprint::bbf {
    struct nil_execution_proposal {
        std::uint64_t parent_height;
        std::array<std::uint8_t, 32> parent_hash, main_chain_hash;
        std::vector<std::array<std::uint8_t, 32>> shard_hashes;
        std::vector<std::vector<std::uint8_t>> inbound, forwarded;
    };

    struct nil_execution_block_data {
        using bytes = std::vector<std::uint8_t>;
        bytes parent_header, header;
        std::vector<bytes> inbound, outbound, receipts;
        std::vector<nil_state_path::proof_bytes> refund_account_proofs;
        std::set<std::size_t> created_refunds;
        // Creation which splits a leaf/extension also opens one account below the surviving child.
        std::map<std::size_t, nil_state_path::proof_bytes> surviving_account_proofs;
    };

    struct nil_unverified_block_transaction : std::invalid_argument {
        std::size_t index;
        nil_evmpp_entry_report comparison;
        nil_unverified_block_transaction(std::size_t i, nil_evmpp_entry_report entry) :
            std::invalid_argument("Cannot verify Nil inbound transaction " + std::to_string(i) +
                                  " under EVM++ rules (gas limit " + std::to_string(entry.gas_limit) +
                                  ", intrinsic gas " + std::to_string(entry.intrinsic_gas) + ", receipt gas " +
                                  std::to_string(entry.receipt_gas_used) + ")"),
            index(i), comparison(std::move(entry)) {
        }
    };

    // The verifier supplies the expected identities and its own copy of the
    // proposal, and selects a trusted key matching shape and chain configuration.
    template<typename Field>
    std::vector<std::vector<typename Field::value_type>> nil_execution_block_public_inputs(
        const zkevm_big_field::nil_execution_block_shape &shape, std::span<const std::uint8_t> parent_hash,
        std::span<const std::uint8_t> block_hash, const nil_execution_proposal &proposal) {
        shape.headers.gas_increase();
        const auto shard = shape.headers.shard_id;
        auto valid = [shard](auto hash) {
            return hash.size() == 32 && hash[0] == (shard >> 8) && hash[1] == (shard & 255);
        };
        if (!valid(parent_hash) || !valid(block_hash)) {
            throw std::invalid_argument("Expected two block identities on the configured regular shard");
        }
        if (!std::ranges::equal(proposal.parent_hash, parent_hash)) {
            throw std::invalid_argument("Nil proposal names a different parent block");
        }
        if (proposal.inbound.size() > 4096 || proposal.inbound.size() != shape.refund_accounts.size()) {
            throw std::invalid_argument("Nil proposal inbound count differs from the block execution profile");
        }
        if (proposal.forwarded.size() != shape.forwarded.size() || proposal.forwarded.size() > 4096 ||
            proposal.shard_hashes.size() > 4096) {
            throw std::invalid_argument("Invalid forwarding or child-shard count for Nil proposal");
        }
        using trie_policy = mpt::nil_state_trie_policy<crypto3::hashes::poseidon<nil_byte_policy>>;
        const auto child_root = mpt::nil_child_blocks_root<trie_policy>(proposal.shard_hashes);
        std::vector<typename Field::value_type> column;
        auto append = [&](const auto &bytes) { column.insert(column.end(), bytes.begin(), bytes.end()); };
        append(parent_hash);
        append(block_hash);
        append(proposal.main_chain_hash);
        append(child_root);
        for (std::size_t i = 0; i < 8; ++i)
            column.emplace_back((proposal.parent_height >> (8 * i)) & 255);
        for (const auto &record : proposal.inbound) {
            if (record.size() != shape.refund_record.size())
                throw std::invalid_argument("Invalid Nil refund proposal size");
            shape.refund_record.for_fixed_bytes([&](std::size_t pos, std::uint8_t expected) {
                if (record[pos] != expected)
                    throw std::invalid_argument("Invalid Nil refund proposal encoding");
            });
            append(record);
        }
        for (std::size_t i = 0; i < shape.forwarded.size(); ++i) {
            const auto &bytes = proposal.forwarded[i];
            const auto &tx = shape.forwarded[i];
            if (bytes.size() != tx.size())
                throw std::invalid_argument("Forwarded transaction size differs from setup");
            tx.for_fixed_bytes([&](std::size_t pos, std::uint8_t value) {
                if (bytes[pos] != value)
                    throw std::invalid_argument("Forwarded transaction encoding differs from setup");
            });
            append(bytes);
        }
        return {std::move(column)};
    }

    inline auto prepare_nil_execution_block(const nil_execution_block_data &data,
                                            const nil_execution_proposal &proposal,
                                            std::span<const std::uint8_t> parent_hash,
                                            std::span<const std::uint8_t> block_hash, std::uint32_t shard_id,
                                            double gas_price_scale) {
        using namespace zkevm_big_field;
        using field = nil_byte_policy::field_type;
        using circuit = nil_execution_block<field, GenerationStage::assignment>;
        using layout = nil_block_data_roots<std::uint8_t>;
        nil_verified_header_pair(data.parent_header, parent_hash, data.header, block_hash, shard_id);
        if (data.inbound.size() > 4096)
            throw std::invalid_argument("Nil proposal exceeds its inbound transaction limit");
        if (data.receipts.size() != data.inbound.size())
            throw std::invalid_argument("Incomplete Nil receipt list");
        nil_execution_block_shape shape {};
        for (std::size_t i = 0; i < data.inbound.size(); ++i) {
            const auto &record = data.inbound[i];
            if (record.size() != shape.refund_record.size() || record.front() != shape.refund_record.flags)
                throw nil_unverified_block_transaction(i,
                                                       inspect_nil_evmpp_entry(data.header, record, data.receipts[i]));
        }
        if (proposal.inbound != data.inbound)
            throw std::invalid_argument("Nil refund list differs from its proposal");
        if (data.refund_account_proofs.size() != data.inbound.size())
            throw std::invalid_argument("Expected one account proof per Nil refund");
        shape.created_refunds = data.created_refunds;
        if (!shape.created_refunds.empty() && *shape.created_refunds.rbegin() >= data.inbound.size())
            throw std::invalid_argument("Nil refund creation index exceeds the proposal");
        for (std::size_t i = 0; i < data.inbound.size(); ++i) {
            const auto &record = data.inbound[i];
            std::array<std::uint8_t, 32> key {};
            std::copy_n(record.begin() + nil_transaction_shape::to_offset, 20, key.begin() + 12);
            shape.refund_accounts.push_back(
                nil_state_path::parse(data.refund_account_proofs[i], key, nil_smart_contract_layout::encoded_size));
        }
        for (const auto &[i, proof] : data.surviving_account_proofs) {
            if (!data.created_refunds.contains(i) || proof.empty() ||
                proof.back().size() < nil_smart_contract_layout::encoded_size)
                throw std::invalid_argument("Invalid surviving Nil account proof");
            std::array<std::uint8_t, 32> key {};
            std::copy_n(proof.back().end() - nil_smart_contract_layout::encoded_size, 20, key.begin() + 12);
            shape.surviving_accounts[i] = nil_state_path::parse(proof, key, nil_smart_contract_layout::encoded_size);
        }
        std::uint64_t parent_count = 0;
        for (std::size_t i = 0; i < 8; ++i) {
            parent_count |= std::uint64_t(data.parent_header[layout::receipts_offset - 8 + i]) << (8 * i);
        }
        shape.headers = {shard_id, parent_count, gas_price_scale};
        if (proposal.forwarded.size() > 4096)
            throw std::invalid_argument("Nil proposal exceeds its forwarding limit");
        for (const auto &tx : proposal.forwarded)
            shape.forwarded.push_back(nil_transaction_shape::parse(tx));
        if (data.outbound != proposal.forwarded) {
            throw std::invalid_argument("Outbound transactions differ from the ordered proposal forwarding list");
        }
        const auto statement = nil_execution_block_public_inputs<field>(shape, parent_hash, block_hash, proposal);
        circuit::input_type input {};
        for (const auto &[i, proof] : data.surviving_account_proofs) {
            for (const auto &node : proof)
                input.surviving_proofs[i].emplace_back(node.begin(), node.end());
        }
        auto next = statement.front().begin();
        auto take = [&](auto &value) {
            std::copy_n(next, value.size(), value.begin());
            next += value.size();
        };
        take(input.parent_hash);
        take(input.block_hash);
        take(input.main_chain_hash);
        take(input.child_blocks_root);
        take(input.parent_height);
        for (std::size_t i = 0; i < data.inbound.size(); ++i) {
            take(input.proposal_refunds.emplace_back(shape.refund_record.size()));
            input.block.inbound.emplace_back(data.inbound[i].begin(), data.inbound[i].end());
            input.block.receipts.emplace_back(data.receipts[i].begin(), data.receipts[i].end());
            auto &proof = input.recipient_proofs.emplace_back();
            for (const auto &node : data.refund_account_proofs[i])
                proof.emplace_back(node.begin(), node.end());
        }
        input.parent_header.assign(data.parent_header.begin(), data.parent_header.end());
        input.block.block_data.assign(data.header.begin(), data.header.end());
        for (const auto &tx : data.outbound)
            input.block.outbound.emplace_back(tx.begin(), tx.end());
        for (const auto &tx : proposal.forwarded)
            input.proposal_forwarded.emplace_back(tx.begin(), tx.end());
        return std::pair {std::move(shape), std::move(input)};
    }
}    // namespace nil::blueprint::bbf
