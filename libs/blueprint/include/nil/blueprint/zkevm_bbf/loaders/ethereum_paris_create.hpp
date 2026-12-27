#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <stdexcept>
#include <utility>

#include <nil/blueprint/zkevm_bbf/types/ethereum_rlp.hpp>

namespace nil::blueprint::bbf::ethereum_paris_detail {
    struct creation_result {
        std::uint64_t gas;
        bool success;
        ethereum_rlp::bytes runtime;
        bool reverted = false;
    };

    // Execute the two supported top-level initcode forms with initially empty
    // stack, memory and return data. Gas supplied here excludes intrinsic gas.
    inline creation_result paris_create(ethereum_rlp::view initcode, std::uint64_t available, bool collision) {
        // EIP-684 aborts before reading the first byte of initcode.
        if (collision)
            return {available, false, {}};
        if (initcode.empty() || initcode.front() == 0x00)
            return {0, true, {}};
        if (initcode.size() < 10)
            throw std::invalid_argument("Unsupported Paris creation initcode");
        const auto size = initcode[2], offset = initcode[5];
        const std::array<std::uint8_t, 10> constructor {0x3d, 0x60, size, 0x80, 0x60, offset, 0x3d, 0x39, 0x81, 0xf3};
        if (!std::ranges::equal(initcode.first(10), constructor))
            throw std::invalid_argument("Unsupported Paris creation initcode");

        // CODECOPY charges three gas per word plus memory expansion from zero.
        // The PUSH1 size bounds memory to eight words, so its quadratic fee is zero.
        const std::uint64_t words = (size + 31) / 32;
        const std::uint64_t gas = 19 + 6 * words + 200 * size;
        if (gas > available)
            return {available, false, {}};
        ethereum_rlp::bytes runtime(size, 0);
        if (offset < initcode.size()) {
            std::copy_n(initcode.begin() + offset, std::min(runtime.size(), initcode.size() - offset), runtime.begin());
        }
        if (!runtime.empty() && runtime.front() == 0xef)
            return {available, false, {}};    // EIP-3541.
        return {gas, true, std::move(runtime)};
    }
}    // namespace nil::blueprint::bbf::ethereum_paris_detail
