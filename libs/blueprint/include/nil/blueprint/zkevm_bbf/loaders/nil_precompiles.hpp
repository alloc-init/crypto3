#pragma once

#include <algorithm>
#include <array>
#include <span>

#include <nil/blueprint/zkevm_bbf/loaders/ethereum_paris_precompiles.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/nil_poseidon_precompile.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/nil_verify_signature_precompile.hpp>

namespace nil::blueprint::bbf {
    inline ethereum_paris_detail::precompile_result
        evaluate_nil_precompile(std::span<const std::uint8_t, 20> address, std::span<const std::uint8_t> data,
                                std::uint64_t available, ethereum_paris_detail::precompile_capacity capacity = {}) {
        using namespace ethereum_paris_detail;
        if (std::ranges::all_of(address.first<19>(), [](auto byte) { return byte == 0; })) {
            const auto id = address.back();
            if (id == 0xd5)
                return evaluate_nil_poseidon_precompile(data, available);
            if (id == 0xfe)
                return evaluate_nil_verify_signature_precompile(data, available);
            if (id == 5)
                return modexp_with_rules(data, available, capacity.modexp_operand_bytes, modexp_rules::pinned_nil);
            if (id >= 1 && id <= 9)
                return paris_precompile(id, data, available, capacity);
        }
        throw std::invalid_argument("Unsupported pinned Nil precompile address");
    }
}    // namespace nil::blueprint::bbf
