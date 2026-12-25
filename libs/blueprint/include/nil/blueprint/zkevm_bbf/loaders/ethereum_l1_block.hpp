#pragma once

#include <nil/crypto3/algebra/fields/arithmetic_params/alt_bn128.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/circuits/ethereum_l1_transfer.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/ethereum_l1_state.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/ethereum_l1_transfer.hpp>

namespace nil::blueprint::bbf {
    using ethereum_l1_field = nil::crypto3::algebra::fields::alt_bn128_scalar_field<254>;
    using ethereum_l1_circuit = zkevm_big_field::ethereum_l1_transfer<ethereum_l1_field, GenerationStage::assignment>;

    using ethereum_l1_call_circuit =
        zkevm_big_field::ethereum_l1_call_settlement<ethereum_l1_field, GenerationStage::assignment>;

    struct ethereum_l1_block_data {
        ethereum_rlp::bytes parent_header, block, receipt;
        // The indices are sender, recipient and fee recipient. Their addresses are
        // derived from the signature and the header, never from witness metadata.
        std::array<ethereum_account_proof, 3> before, after;
        ethereum_rlp::bytes code;
    };

    // The full Ethereum block body and both trusted identities are supplied on
    // verification as well as proving. The sender and every state value entering
    // the arithmetic circuit come from this validation of public Ethereum data.
    struct ethereum_l1_block_state {
        ethereum_paris_transfer tx;
        std::array<ethereum_l1_account_change, 3> accounts;
    };

    inline ethereum_l1_block_state
        authenticate_ethereum_l1_block_state(const ethereum_l1_block_data &data,
                                             const ethereum_rlp::digest &expected_parent,
                                             const ethereum_rlp::digest &expected_block, std::uint64_t chain_id,
                                             ethereum_paris_profile profile = ethereum_paris_profile::eth_transfer) {
        using namespace ethereum_rlp;
        const auto body = ethereum_paris_detail::parse_single_transaction_body(data.block);
        const auto tx =
            validate_ethereum_paris_transfer(data.parent_header, body.header, body.transaction, data.receipt,
                                             expected_parent, expected_block, chain_id, profile);
        std::optional<digest> recipient_code;
        if (profile == ethereum_paris_profile::erc20_approve)
            recipient_code.emplace() = crypto3::hash<ethereum_keccak>(data.code);
        const auto accounts = authenticate_l1_transfer_state(tx.parent_state_root, tx.state_root,
                                                             {tx.sender, tx.recipient, tx.beneficiary}, data.before,
                                                             data.after, recipient_code);
        return {tx, accounts};
    }

    template<typename Circuit>
    inline typename Circuit::input_type ethereum_l1_settlement_inputs(const ethereum_l1_block_state &state) {
        using namespace ethereum_rlp;
        const auto &[tx, accounts] = state;
        typename Circuit::input_type in;
        std::size_t next = 0;
        for (const auto &id : {tx.parent_hash, tx.block_hash}) {
            for (std::size_t half = 0; half < 2; ++half) {
                ethereum_l1_field::value_type v {};
                for (auto byte : view(id).subspan(16 * half, 16))
                    v = v * 256 + byte;
                in.block_ids[next++] = v;
            }
        }
        auto word = [](integer v) {
            if (v < 0 || (v >> 256) != 0)
                throw std::invalid_argument("Amount exceeds Ethereum uint256");
            typename Circuit::word result;
            for (auto &limb : result) {
                limb = static_cast<std::uint64_t>(v & UINT64_MAX);
                v >>= 64;
            }
            return result;
        };
        in.gas_limit = tx.gas_limit;
        in.gas_used = tx.gas_used;
        in.tx_nonce = tx.nonce;
        in.sender_nonce_before = accounts[0].before.nonce;
        in.sender_nonce_after = accounts[0].after.nonce;
        in.value = word(tx.value);
        in.base_fee = word(tx.base_fee);
        in.effective_gas_price = word(tx.effective_gas_price);
        in.max_fee_per_gas = word(tx.max_fee_per_gas);
        for (std::size_t i = 0; i < accounts.size(); ++i) {
            in.before[i] = word(accounts[i].before.balance);
            in.after[i] = word(accounts[i].after.balance);
        }
        return in;
    }

    inline ethereum_l1_circuit::input_type authenticate_ethereum_l1_block(const ethereum_l1_block_data &data,
                                                                          const ethereum_rlp::digest &parent,
                                                                          const ethereum_rlp::digest &child,
                                                                          std::uint64_t chain_id) {
        return ethereum_l1_settlement_inputs<ethereum_l1_circuit>(
            authenticate_ethereum_l1_block_state(data, parent, child, chain_id));
    }

    inline ethereum_l1_call_circuit::input_type
        authenticate_ethereum_l1_call_settlement(const ethereum_l1_block_data &data, const ethereum_rlp::digest &parent,
                                                 const ethereum_rlp::digest &child, std::uint64_t chain_id) {
        return ethereum_l1_settlement_inputs<ethereum_l1_call_circuit>(
            authenticate_ethereum_l1_block_state(data, parent, child, chain_id, ethereum_paris_profile::erc20_approve));
    }
}    // namespace nil::blueprint::bbf
