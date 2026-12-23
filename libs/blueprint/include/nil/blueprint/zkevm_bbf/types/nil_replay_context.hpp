#pragma once

#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <stdexcept>

#include <nil/blueprint/zkevm_bbf/types/execution_block_context.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_block_hash.hpp>

namespace nil::blueprint::bbf {
    // Match Nil d67cbbe RemoteTracer.GetBlockTraces. The live node and replay
    // tracer construct different contexts. This function binds the replay context.
    inline execution_block_context nil_verified_replay_block_context(std::span<const std::uint8_t> previous_header,
                                                                     std::span<const std::uint8_t>
                                                                         previous_hash,
                                                                     std::span<const std::uint8_t>
                                                                         current_header,
                                                                     std::span<const std::uint8_t>
                                                                         current_hash,
                                                                     std::uint32_t shard_id) {
        const auto pair =
            nil_verified_header_pair(previous_header, previous_hash, current_header, current_hash, shard_id);
        if (pair.previous_height > std::numeric_limits<std::size_t>::max()) {
            throw std::out_of_range("Nil replay block number exceeds the EVM++ loader's range");
        }
        return {static_cast<std::size_t>(pair.previous_height), pair.current_timestamp};
    }
}    // namespace nil::blueprint::bbf
