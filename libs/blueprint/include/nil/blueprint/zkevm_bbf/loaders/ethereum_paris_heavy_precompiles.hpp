#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <stdexcept>

#include <nil/blueprint/zkevm_bbf/types/ethereum_precompile_result.hpp>
#include <nil/crypto3/hash/detail/blake2b/blake2b_functions.hpp>

namespace nil::blueprint::bbf::ethereum_paris_detail {
    class precompile_capacity_error : public std::length_error {
    public:
        using std::length_error::length_error;
    };

    // EIP-198 reads beyond calldata as zero. Keep offsets wide until they lie inside the span.
    inline ethereum_rlp::integer modexp_padded_integer(ethereum_rlp::view data, const ethereum_rlp::integer &offset,
                                                       std::size_t length) {
        if (length == 0 || offset >= data.size())
            return 0;
        const auto start = static_cast<std::size_t>(offset);
        const auto present = std::min(length, data.size() - start);
        auto value = ethereum_rlp::from_big_endian(data.subspan(start, present));
        if (value != 0)
            value <<= 8 * (length - present);
        return value;
    }

    enum class modexp_rules { paris, pinned_nil };

    inline precompile_result modexp_with_rules(ethereum_rlp::view data, std::uint64_t available,
                                               std::size_t max_operand_bytes, modexp_rules rules) {
        using ethereum_rlp::integer;
        auto base_length = modexp_padded_integer(data, 0, 32);
        auto exponent_length = modexp_padded_integer(data, 32, 32);
        auto modulus_length = modexp_padded_integer(data, 64, 32);

        // EIP-2565 uses the most significant 32 exponent bytes, including any implicit trailing zeros.
        const auto head_length = static_cast<std::size_t>(std::min(exponent_length, integer(32)));
        const auto head = modexp_padded_integer(data, 96 + base_length, head_length);
        integer iterations = head == 0 ? 0 : boost::multiprecision::msb(head);
        if (exponent_length > 32)
            iterations += 8 * (exponent_length - 32);
        const integer words = (std::max(base_length, modulus_length) + 7) / 8;
        const integer quotient = words * words * std::max(iterations, integer(1)) / 3;
        integer cost = std::max(quotient, integer(200));
        if (rules == modexp_rules::pinned_nil) {
            // The pinned Go node prices the 256-bit headers, saturates the gas,
            // then decodes the lengths again with big.Int.Uint64 for execution.
            const integer mask = std::numeric_limits<std::uint64_t>::max();
            cost = std::min(cost, mask);
            base_length &= mask;
            exponent_length &= mask;
            modulus_length &= mask;
        }
        if (cost > available)
            return {available, false, {}};

        precompile_result result {static_cast<std::uint64_t>(cost), true, {}};
        if (base_length == 0 && modulus_length == 0)
            return result;
        if (rules == modexp_rules::pinned_nil &&
            (base_length > max_operand_bytes || exponent_length > max_operand_bytes ||
             base_length + exponent_length > std::numeric_limits<std::uint64_t>::max()))
            throw precompile_capacity_error("Nil MODEXP operand exceeds the prover byte capacity");
        if (modulus_length == 0)
            return result;
        const integer exponent_offset = 96 + base_length;
        const integer modulus_offset = exponent_offset + exponent_length;
        if (modulus_length > max_operand_bytes)
            throw precompile_capacity_error("Paris MODEXP output exceeds the prover byte capacity");
        const auto width = static_cast<std::size_t>(modulus_length);
        result.output.resize(width);
        const auto modulus = modexp_padded_integer(data, modulus_offset, width);
        if (modulus <= 1)
            return result;
        if (base_length > max_operand_bytes || exponent_length > max_operand_bytes)
            throw precompile_capacity_error("Paris MODEXP operand exceeds the prover byte capacity");

        const auto base = modexp_padded_integer(data, 96, static_cast<std::size_t>(base_length));
        const auto exponent = modexp_padded_integer(data, exponent_offset, static_cast<std::size_t>(exponent_length));
        const auto encoded = ethereum_rlp::big_endian(boost::multiprecision::powm(base, exponent, modulus));
        std::copy(encoded.begin(), encoded.end(), result.output.end() - encoded.size());
        return result;
    }

    inline precompile_result paris_modexp(ethereum_rlp::view data, std::uint64_t available,
                                          std::size_t max_operand_bytes = 4096) {
        return modexp_with_rules(data, available, max_operand_bytes, modexp_rules::paris);
    }

    // EIP-152 supplies both counters, the final flag and the exact number of BLAKE2b rounds.
    inline precompile_result paris_blake2f(ethereum_rlp::view data, std::uint64_t available,
                                           std::uint32_t max_rounds = 1'000'000) {
        if (data.size() != 213 || data[212] > 1)
            return {available, false, {}};
        std::uint32_t rounds = 0;
        for (auto byte : data.first(4))
            rounds = (rounds << 8) | byte;
        if (rounds > available)
            return {available, false, {}};
        if (rounds > max_rounds)
            throw precompile_capacity_error("Paris BLAKE2F exceeds the prover round capacity");

        using blake = crypto3::hashes::detail::blake2b_functions<512>;
        using words = std::array<blake::word_type, 16>;
        auto little_word = [&](std::size_t start) {
            blake::word_type word = 0;
            for (std::size_t i = 0; i < 8; ++i)
                word |= blake::word_type(data[start + i]) << (8 * i);
            return word;
        };
        words state {}, message {};
        std::array<blake::word_type, 8> h {};
        for (std::size_t i = 0; i < h.size(); ++i)
            h[i] = little_word(4 + 8 * i);
        for (std::size_t i = 0; i < message.size(); ++i)
            message[i] = little_word(68 + 8 * i);
        std::copy(h.begin(), h.end(), state.begin());
        const auto &iv = blake::iv_generator {}();
        std::copy(iv.begin(), iv.end(), state.begin() + 8);
        state[12] ^= little_word(196);
        state[13] ^= little_word(204);
        if (data[212])
            state[14] = ~state[14];

        using round_fn = void (*)(words &, const words &);
        static constexpr std::array<round_fn, 10> schedule {
            blake::round<0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15>,
            blake::round<14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3>,
            blake::round<11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4>,
            blake::round<7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8>,
            blake::round<9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13>,
            blake::round<2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9>,
            blake::round<12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11>,
            blake::round<13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10>,
            blake::round<6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5>,
            blake::round<10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0>};
        for (std::uint32_t i = 0; i < rounds; ++i)
            schedule[i % schedule.size()](state, message);
        precompile_result result {rounds, true, ethereum_rlp::bytes(64)};
        for (std::size_t i = 0; i < h.size(); ++i) {
            const auto word = h[i] ^ state[i] ^ state[i + 8];
            for (std::size_t j = 0; j < 8; ++j)
                result.output[8 * i + j] = static_cast<std::uint8_t>(word >> (8 * j));
        }
        return result;
    }
}    // namespace nil::blueprint::bbf::ethereum_paris_detail
