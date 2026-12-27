#pragma once

#include <algorithm>
#include <array>
#include <cstdint>

namespace nil::blueprint::bbf {
    // Address and slot use their raw key bytes. Values use Nil Uint256 SSZ order.
    struct nil_storage_change {
        std::array<std::uint8_t, 20> address;
        std::array<std::uint8_t, 32> slot, before, after;

        std::array<std::uint8_t, 116> bytes() const {
            std::array<std::uint8_t, 116> result;
            auto next = std::copy(address.begin(), address.end(), result.begin());
            next = std::copy(slot.begin(), slot.end(), next);
            next = std::copy(before.begin(), before.end(), next);
            std::copy(after.begin(), after.end(), next);
            return result;
        }
    };

}    // namespace nil::blueprint::bbf
