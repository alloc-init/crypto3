#pragma once

#include <array>
#include <cstdint>

#include <nil/crypto3/hash/algorithm/hash.hpp>
#include <nil/crypto3/hash/keccak.hpp>

namespace nil::blueprint::bbf {
    // Execution headers, bytecode, signatures and logs always use Ethereum's Keccak-256.
    using ethereum_keccak = crypto3::hashes::keccak_1600<256>;
    inline const std::array<std::uint8_t, 32> ethereum_empty_code_hash =
        crypto3::hash<ethereum_keccak>(std::array<std::uint8_t, 0> {});
}    // namespace nil::blueprint::bbf
