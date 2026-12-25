#pragma once

#include <nil/blueprint/zkevm_bbf/loaders/ethereum_l1_transfer.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/ethereum_paris_curve_precompiles.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/ethereum_paris_heavy_precompiles.hpp>
#include <nil/blueprint/zkevm_bbf/types/ethereum_precompile_result.hpp>
#include <nil/crypto3/hash/algorithm/hash.hpp>
#include <nil/crypto3/hash/ripemd.hpp>
#include <nil/crypto3/hash/sha2.hpp>

namespace nil::blueprint::bbf::ethereum_paris_detail {
    struct precompile_capacity {
        std::size_t modexp_operand_bytes = 4096;
        std::uint32_t blake2_rounds = 1000000;
    };

    // Paris precompiles 1–4 have input-independent success once the call
    // can pay their base and per-word charge. Invalid ECRECOVER returns no bytes.
    inline precompile_result paris_precompile(unsigned id, view data, std::uint64_t available,
                                              precompile_capacity capacity = {}) {
        static constexpr std::array<unsigned, 4> base {3000, 60, 600, 15}, per_word {0, 12, 120, 3};
        if (id == 5)
            return paris_modexp(data, available, capacity.modexp_operand_bytes);
        if (id >= 6 && id <= 8)
            return paris_curve_precompile(id, data, available);
        if (id == 9)
            return paris_blake2f(data, available, capacity.blake2_rounds);
        if (id < 1 || id > 9)
            throw std::invalid_argument("Unknown Paris precompile");
        const auto words = data.size() / 32 + (data.size() % 32 != 0);
        const integer cost = base[id - 1] + integer(words) * per_word[id - 1];
        if (cost > available)
            return {available, false, {}};
        precompile_result result {static_cast<std::uint64_t>(cost), true, {}};
        if (id == 1) {
            std::array<std::uint8_t, 128> input {};
            std::copy_n(data.begin(), std::min(input.size(), data.size()), input.begin());
            const auto v = from_big_endian(view(input).subspan(32, 32));
            if (v != 27 && v != 28)
                return result;
            digest message;
            std::copy_n(input.begin(), message.size(), message.begin());
            try {
                const auto address =
                    recover(message, from_big_endian(view(input).subspan(64, 32)),
                            from_big_endian(view(input).subspan(96, 32)), static_cast<unsigned>(v - 27), false);
                result.output.resize(12);
                result.output.insert(result.output.end(), address.begin(), address.end());
            } catch (const std::invalid_argument &) {
                // This precompile accepts high-s and signals invalid signatures with empty output.
            }
        } else if (id == 2) {
            using hash = crypto3::hashes::sha2<256>;
            const hash::digest_type digest = crypto3::hash<hash>(data.begin(), data.end());
            result.output.assign(digest.begin(), digest.end());
        } else if (id == 3) {
            using hash = crypto3::hashes::ripemd160;
            const hash::digest_type digest = crypto3::hash<hash>(data.begin(), data.end());
            result.output.resize(12);
            result.output.insert(result.output.end(), digest.begin(), digest.end());
        } else {
            result.output.assign(data.begin(), data.end());
        }
        return result;
    }
}    // namespace nil::blueprint::bbf::ethereum_paris_detail
