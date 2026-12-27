#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <stdexcept>

namespace nil::blueprint::bbf {
    inline constexpr std::uint64_t evmpp_message_call_base_gas = 21000;
    inline constexpr std::uint64_t evmpp_zero_data_gas = 4;
    inline constexpr std::uint64_t evmpp_nonzero_data_gas = 16;

    // The EVM++ loader treats a zero To as creation and holds access lists as sets.
    inline std::uint64_t evmpp_intrinsic_gas(std::span<const std::uint8_t> calldata, bool creation,
                                             std::size_t accounts = 0, std::size_t slots = 0) {
        std::uint64_t gas = evmpp_message_call_base_gas + (creation ? 32000 : 0);
        auto charge = [&](std::size_t units, std::uint64_t price) {
            if (units > (std::numeric_limits<std::uint64_t>::max() - gas) / price) {
                throw std::overflow_error("EVM++ transaction intrinsic gas exceeds uint64");
            }
            gas += units * price;
        };
        const auto zeros = static_cast<std::size_t>(std::ranges::count(calldata, std::uint8_t {0}));
        charge(zeros, evmpp_zero_data_gas);
        charge(calldata.size() - zeros, evmpp_nonzero_data_gas);
        if (creation)
            charge(calldata.size() / 32 + (calldata.size() % 32 != 0), 2);
        charge(accounts, 2400);
        charge(slots, 1900);
        return gas;
    }
}    // namespace nil::blueprint::bbf
