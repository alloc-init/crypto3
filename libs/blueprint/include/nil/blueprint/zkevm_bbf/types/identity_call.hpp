#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace nil::blueprint::bbf {
    struct identity_call_event {
        std::size_t call_id;
        std::size_t gas;
        std::vector<std::uint8_t> calldata;
    };
}    // namespace nil::blueprint::bbf
