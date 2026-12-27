#pragma once

#include <nil/blueprint/zkevm_bbf/types/ethereum_rlp.hpp>

namespace nil::blueprint::bbf::ethereum_paris_detail {
    struct precompile_result {
        std::uint64_t gas;
        bool success;
        ethereum_rlp::bytes output;
    };
}    // namespace nil::blueprint::bbf::ethereum_paris_detail
