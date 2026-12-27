#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

#include <nil/crypto3/hash/poseidon.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_byte_policy.hpp>
#include <nil/crypto3/hash/algorithm/hash.hpp>
#include <nil/crypto3/hash/keccak.hpp>
#include <nil/blueprint/zkevm_bbf/types/execution_code_identity.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_block_hash.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_state_path.hpp>

namespace nil::blueprint::bbf {
    template<typename MembershipField>
    struct nil_account_code_statement {
        std::vector<std::vector<typename MembershipField::value_type>> membership_inputs;
        execution_code_identity execution_code;
    };

    // Verify membership_inputs under the trusted account-only pre-state key.
    // The pinned node stores Poseidon over right-zero-padded byte chunks. The
    // exact length must come from the verifier's independent program statement.
    template<typename MembershipField>
    nil_account_code_statement<MembershipField>
        nil_account_code_inputs(std::span<const std::uint8_t> header, std::span<const std::uint8_t> expected_hash,
                                std::uint32_t shard, std::span<const std::uint8_t, 20> address,
                                std::span<const std::uint8_t> record, std::size_t expected_code_length,
                                std::span<const std::uint8_t> code) {
        using layout = nil_smart_contract_layout;
        if (code.size() != expected_code_length || record.size() != layout::encoded_size) {
            throw std::invalid_argument("Nil account record or program length differs from verifier input");
        }
        if (!std::equal(address.begin(), address.end(), record.begin())) {
            throw std::invalid_argument("Address differs from the Nil account");
        }
        using hash_type = crypto3::hashes::poseidon<nil_byte_policy>;
        const hash_type::digest_type code_hash = crypto3::hash<hash_type>(code.begin(), code.end());
        if (!std::ranges::equal(code_hash, record.subspan(layout::code_hash_offset, 32))) {
            throw std::invalid_argument("Program bytes differ from the Nil account");
        }
        auto inputs = nil_verified_block_public_inputs<MembershipField>(header, expected_hash, shard);
        auto &column = inputs.front();
        column.insert(column.end(), address.begin(), address.end());
        column.insert(column.end(), record.begin(), record.end());
        using keccak = crypto3::hashes::keccak_1600<256>;
        const keccak::digest_type digest = crypto3::hash<keccak>(code.begin(), code.end());
        execution_code_identity identity {expected_code_length, {}};
        std::copy(digest.begin(), digest.end(), identity.keccak.begin());
        return {std::move(inputs), identity};
    }
}    // namespace nil::blueprint::bbf
