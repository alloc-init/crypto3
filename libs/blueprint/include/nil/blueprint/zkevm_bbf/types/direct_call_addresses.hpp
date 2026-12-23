#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <span>
#include <utility>
#include <nil/blueprint/zkevm_bbf/types/evm_execution_protocol.hpp>

namespace nil::blueprint::bbf {
    // When the high 144 address bits are zero, these intervals can carry bytecode
    // in the bounded direct-call relation. The loader uses zero for contract creation.
    using direct_call_address_interval = std::pair<std::uint16_t, std::uint16_t>;
    inline std::span<const direct_call_address_interval> direct_call_root_intervals(evm_execution_protocol rules) {
        static constexpr std::array<direct_call_address_interval, 1> paris {{{0x0a, 0xffff}}};
        // nil/internal/vm/precompiled.go at d67cbbe, including the chain-specific addresses.
        static constexpr std::array<direct_call_address_interval, 3> nil {
            {{0x14, 0xcf}, {0xdb, 0xfb}, {0x100, 0xffff}}};
        return rules == evm_execution_protocol::ethereum_paris ? std::span<const direct_call_address_interval>(paris) :
                                                                 std::span<const direct_call_address_interval>(nil);
    }

    template<class Word>
    bool direct_call_accepts_root(evm_execution_protocol rules, const Word &address) {
        if (address > 65535)
            return true;
        return std::ranges::any_of(direct_call_root_intervals(rules), [&](const auto &range) {
            return address >= range.first && address <= range.second;
        });
    }
}    // namespace nil::blueprint::bbf
