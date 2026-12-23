#pragma once

#include <map>
#include <optional>
#include <nil/blueprint/zkevm_bbf/big_field/circuits/ethereum_l1_transfers.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/ethereum_authenticated_trie.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/ethereum_l1_block.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/ethereum_paris_create.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/ethereum_paris_precompiles.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/ethereum_paris_runtime.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/circuits/ethereum_l1_body_roots.hpp>

namespace nil::blueprint::bbf {
    struct ethereum_l1_transfers_data {
        ethereum_rlp::bytes parent_header, block;
        std::vector<ethereum_rlp::bytes> receipts, parent_nodes;
        // Presence selects the public-code settlement key. New deployments
        // supply their own runtime bytes as execution advances through the block.
        std::optional<std::vector<ethereum_rlp::bytes>> codes;
    };

    using ethereum_transfers_circuit =
        zkevm_big_field::ethereum_l1_transfers<ethereum_l1_field, GenerationStage::assignment>;

    inline ethereum_transfers_circuit::input_type authenticate_ethereum_l1_transfers(
        const ethereum_l1_transfers_data &data, const ethereum_rlp::digest &expected_parent,
        const ethereum_rlp::digest &expected_block, std::uint64_t chain_id, std::size_t max_transactions,
        ethereum_paris_detail::precompile_capacity capacity = {}) {
        using namespace ethereum_rlp;
        using namespace ethereum_paris_detail;
        const auto body = zkevm_small_field::ethereum_paris_body_envelopes(data.block);
        const auto [parent, child] =
            validate_headers(data.parent_header, body.header, expected_parent, expected_block, chain_id);
        if (body.transactions.size() > max_transactions)
            throw std::length_error("Block exceeds transaction capacity");
        if (body.transactions.size() != data.receipts.size() || child.bloom != decltype(child.bloom) {})
            throw std::invalid_argument("Invalid transfer count or logs Bloom");
        ethereum_transfers_circuit::input_type result;
        if (body.transactions.empty()) {
            const auto empty_root = keccak(bytes {0x80});
            if (child.gas_used || child.transactions != empty_root || child.receipts != empty_root ||
                child.state != parent.state)
                throw std::invalid_argument("Empty Paris block changed state or body roots");
            const std::array words {expected_parent, expected_block, parent.state, child.state};
            for (std::size_t i = 0; i < words.size(); ++i)
                std::copy(words[i].begin(), words[i].end(), result.empty_block[i].begin());
            return result;
        }
        ethereum_keccak_claims claims;
        ethereum_authenticated_trie state(parent.state, data.parent_nodes, claims);
        const auto empty_code = keccak({}), empty_trie = keccak(bytes {0x80});
        std::map<digest, bytes> code_by_hash;
        if (data.codes) {
            if (data.codes->size() > body.transactions.size())
                throw std::length_error("Too many public code preimages for the transaction count");
            for (const auto &code : *data.codes) {
                if (code.size() > 24576)
                    throw std::length_error("Paris runtime exceeds this prover's code capacity");
                if (code.empty() || !code_by_hash.emplace(keccak(code), code).second)
                    throw std::invalid_argument("Invalid or duplicate public Paris runtime");
            }
        }

        auto read_account = [&](const ethereum_address &address) {
            const auto encoded = state.get(address);
            if (encoded.empty())
                return ethereum_l1_account_fields {0, 0, empty_trie, empty_code};
            return ethereum_state_detail::decode_account(encoded);
        };
        auto write_account = [&](const ethereum_address &address, const ethereum_l1_account_fields &account) {
            if (account.balance < 0 || (account.balance >> 256) != 0)
                throw std::invalid_argument("Transfer account balance exceeds uint256");
            if (account.nonce == 0 && account.balance == 0 && account.code_hash == empty_code) {
                state.set(address, {});
            } else {
                state.set(address, encode_list({encode_uint(account.nonce), encode_uint(account.balance),
                                                encode_bytes(account.storage_root), encode_bytes(account.code_hash)}));
            }
        };
        std::uint64_t used = 0;
        for (const auto &raw : body.transactions) {
            const auto type = transaction_type(raw);
            ethereum_l1_block_state step {};
            auto &tx = step.tx;
            tx.parent_hash = expected_parent;
            tx.block_hash = expected_block;
            tx.base_fee = child.base_fee;
            tx.beneficiary = child.beneficiary;
            auto gas = authenticate_signed_call(raw, chain_id, type, tx, signed_call_scope::ordered_settlement);
            bool success = true;
            bool reverted = false;
            auto deployed_code_hash = empty_code;
            const auto destination = from_big_endian(tx.recipient);
            const bool is_precompile = !tx.is_creation && destination >= 1 && destination <= 9;
            if (tx.is_creation) {
                const auto existing = read_account(tx.recipient);
                // Transaction processing increments the sender nonce before EIP-684.
                const bool collision =
                    tx.recipient == tx.sender || existing.nonce != 0 || existing.code_hash != empty_code;
                if (!collision && existing.storage_root != empty_trie)
                    throw std::invalid_argument(
                        "Creation into a non-colliding account with existing storage is unsupported");
                const auto created = data.codes ?
                                         paris_runtime_create(tx.calldata, tx.gas_limit - gas, tx.value, collision) :
                                         paris_create(tx.calldata, tx.gas_limit - gas, collision);
                gas += created.gas;
                success = created.success;
                reverted = created.reverted;
                if (success) {
                    deployed_code_hash = keccak(created.runtime);
                    if (data.codes && !created.runtime.empty())
                        code_by_hash.try_emplace(deployed_code_hash, created.runtime);
                }
            } else if (is_precompile) {
                const auto call =
                    paris_precompile(static_cast<unsigned>(destination), tx.calldata, tx.gas_limit - gas, capacity);
                gas += call.gas;
                success = call.success;
            } else if (data.codes) {
                const auto code_hash = read_account(tx.recipient).code_hash;
                if (code_hash != empty_code) {
                    const auto code = code_by_hash.find(code_hash);
                    if (code == code_by_hash.end())
                        throw std::invalid_argument("Missing authenticated Paris runtime");
                    const auto call = paris_runtime(code->second, tx.calldata, tx.gas_limit - gas, tx.value);
                    gas += call.gas;
                    success = call.success;
                    reverted = call.reverted;
                }
            }
            tx.gas_used = gas;
            if (tx.gas_limit > child.gas_limit - used)
                throw std::invalid_argument("Transaction exceeds remaining block gas pool");
            used += gas;
            if (transfer_receipt(type, used, success) != data.receipts[result.steps.size()])
                throw std::invalid_argument("Incorrect cumulative gas or receipt for ETH transfer");
            // Read each role at the moment it acts. Sender, recipient and fee
            // recipient can alias within a transaction or across transactions.
            auto change = [&](std::size_t i, const ethereum_address &address, const integer &delta) {
                auto before = read_account(address);
                if (i == 0 && before.code_hash != empty_code)
                    throw std::invalid_argument("Expected an empty-code Paris sender");
                if (i == 1 && !data.codes && !is_precompile && !tx.is_creation && before.code_hash != empty_code)
                    throw std::invalid_argument("Missing authenticated Paris runtime");
                auto after = before;
                if (i == 0) {
                    if (before.nonce != tx.nonce || before.balance < tx.value + tx.gas_limit * tx.max_fee_per_gas)
                        throw std::invalid_argument("Invalid signed nonce or insufficient upfront funds");
                    ++after.nonce;
                }
                if (i == 1 && tx.is_creation && success) {
                    after.nonce = 1;    // EIP-161, including empty runtime and zero endowment.
                    after.code_hash = deployed_code_hash;
                }
                after.balance += delta;
                // A failed call reverts the recipient touch. Paris retains
                // the historical RIPEMD160 exception to EIP-161 cleanup.
                if (i != 1 || success || (is_precompile && destination == 3))
                    write_account(address, after);
                step.accounts[i] = {address, std::move(before), std::move(after)};
            };
            const integer transferred = success ? tx.value : integer(0);
            change(0, tx.sender, -transferred - gas * tx.effective_gas_price);
            change(1, tx.recipient, transferred);
            change(2, tx.beneficiary, gas * (tx.effective_gas_price - tx.base_fee));
            auto settlement = ethereum_l1_settlement_inputs<ethereum_transfers_circuit::step_circuit>(step);
            settlement.success = reverted ? 2 : success ? 1 : 0;
            result.steps.push_back(std::move(settlement));
        }
        if (used != child.gas_used ||
            zkevm_small_field::ethereum_ordered_trie_root(body.transactions) != child.transactions ||
            zkevm_small_field::ethereum_ordered_trie_root(data.receipts) != child.receipts ||
            state.root() != child.state)
            throw std::invalid_argument("Executed transfer batch disagrees with a Paris header root");
        return result;
    }
}    // namespace nil::blueprint::bbf
