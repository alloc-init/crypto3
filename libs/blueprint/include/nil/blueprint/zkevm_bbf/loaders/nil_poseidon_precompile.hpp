#pragma once

#include <algorithm>
#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <vector>

#include <nil/crypto3/hash/algorithm/hash.hpp>
#include <nil/crypto3/hash/poseidon.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_byte_policy.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/nil_abi_bytes.hpp>
#include <nil/blueprint/zkevm_bbf/types/ethereum_precompile_result.hpp>

namespace nil::blueprint::bbf {
    inline constexpr std::uint64_t nil_poseidon_call_gas = 10;

    // d67cbbe skips four selector bytes and lets the Go ABI decoder follow the
    // dynamic bytes offset. The offset may be unaligned and padding is optional.
    inline std::optional<std::span<const std::uint8_t>>
        nil_poseidon_precompile_payload(std::span<const std::uint8_t> calldata, std::uint64_t available_gas) {
        if (available_gas < nil_poseidon_call_gas || calldata.size() < 4)
            return std::nullopt;
        return nil_abi_detail::dynamic_bytes(calldata.subspan(4), 0);
    }

    inline ethereum_paris_detail::precompile_result
        evaluate_nil_poseidon_precompile(std::span<const std::uint8_t> calldata, std::uint64_t available_gas) {
        const auto payload = nil_poseidon_precompile_payload(calldata, available_gas);
        if (!payload)
            return {available_gas, false, {}};
        using hash_type = crypto3::hashes::poseidon<nil_byte_policy>;
        const hash_type::digest_type digest = crypto3::hash<hash_type>(payload->begin(), payload->end());
        return {nil_poseidon_call_gas, true, {digest.begin(), digest.end()}};
    }

    // Construct the expected public column of a successful 0xd5 call from its
    // authenticated calldata and alleged result. Placeholder checks the digest.
    template<typename Field>
    auto nil_poseidon_precompile_public_inputs(std::span<const std::uint8_t, 20> address,
                                               std::span<const std::uint8_t> calldata, std::uint64_t available_gas,
                                               std::uint64_t gas_used, std::span<const std::uint8_t> output,
                                               std::size_t setup_payload_size) {
        const auto payload = nil_poseidon_precompile_payload(calldata, available_gas);
        if (address.back() != 0xd5 || !std::ranges::all_of(address.first<19>(), [](auto byte) { return byte == 0; }) ||
            !payload || payload->size() != setup_payload_size || gas_used != nil_poseidon_call_gas ||
            output.size() != 32)
            throw std::invalid_argument("Nil Poseidon call differs from the successful call profile");
        std::vector<std::vector<typename Field::value_type>> columns(1);
        auto &column = columns.front();
        column.assign(payload->begin(), payload->end());
        column.insert(column.end(), output.begin(), output.end());
        return columns;
    }
}    // namespace nil::blueprint::bbf
