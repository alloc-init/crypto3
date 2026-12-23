#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <stdexcept>
#include <vector>

#include <boost/multiprecision/cpp_int.hpp>
#include <nil/crypto3/hash/algorithm/hash.hpp>
#include <nil/crypto3/hash/keccak.hpp>

namespace nil::blueprint::bbf::ethereum_rlp {
    using bytes = std::vector<std::uint8_t>;
    using view = std::span<const std::uint8_t>;
    using digest = std::array<std::uint8_t, 32>;
    using integer = boost::multiprecision::cpp_int;

    inline digest keccak(view input) {
        using hash = nil::crypto3::hashes::keccak_1600<256>;
        const typename hash::digest_type result = nil::crypto3::hash<hash>(input.begin(), input.end());
        return result;
    }

    struct item {
        bool list;
        view encoded, payload;
    };

    // Parse exactly one prefix, leaving the remaining elements of the enclosing list untouched.
    inline item first(view input) {
        if (input.empty())
            throw std::invalid_argument("Truncated RLP prefix");
        const auto prefix = input.front();
        if (prefix < 0x80)
            return {false, input.first(1), input.first(1)};
        const bool list = prefix >= 0xc0;
        const auto offset = list ? 0xc0 : 0x80;
        std::size_t length = prefix - offset, start = 1;
        if (length > 55) {
            const auto digits = length - 55;
            if (digits > sizeof(std::size_t) || digits >= input.size() || input[1] == 0)
                throw std::invalid_argument("Invalid RLP length prefix");
            length = 0;
            for (std::size_t i = 1; i <= digits; ++i)
                length = (length << 8) | input[i];
            if (length < 56)
                throw std::invalid_argument("Noncanonical long RLP prefix");
            start += digits;
        }
        if (length > input.size() - start)
            throw std::invalid_argument("Truncated RLP payload");
        if (!list && length == 1 && input[start] < 0x80)
            throw std::invalid_argument("Noncanonical one-byte RLP string");
        return {list, input.first(start + length), input.subspan(start, length)};
    }

    inline item exact(view input) {
        const auto node = first(input);
        if (node.encoded.size() != input.size())
            throw std::invalid_argument("Trailing bytes after RLP item");
        return node;
    }

    inline std::vector<view> split_list(view encoded) {
        auto node = exact(encoded);
        if (!node.list)
            throw std::invalid_argument("Expected RLP list");
        std::vector<view> fields;
        auto rest = node.payload;
        while (!rest.empty()) {
            const auto child = first(rest);
            fields.push_back(child.encoded);
            rest = rest.subspan(child.encoded.size());
        }
        return fields;
    }

    inline view string_value(view encoded) {
        const auto node = exact(encoded);
        if (node.list)
            throw std::invalid_argument("Expected RLP byte string");
        return node.payload;
    }

    inline integer from_big_endian(view data) {
        integer n = 0;
        for (auto byte : data)
            n = (n << 8) | byte;
        return n;
    }

    inline integer uint_value(view encoded, std::size_t max_bytes = 32) {
        const auto data = string_value(encoded);
        if (data.size() > max_bytes || (!data.empty() && data.front() == 0))
            throw std::invalid_argument("Invalid canonical RLP unsigned integer");
        return from_big_endian(data);
    }

    inline bytes big_endian(integer value) {
        if (value < 0)
            throw std::invalid_argument("Negative RLP integer");
        bytes out;
        while (value != 0) {
            out.push_back(static_cast<std::uint8_t>(value & 255));
            value >>= 8;
        }
        std::reverse(out.begin(), out.end());
        return out;
    }

    inline bytes wrap(std::uint8_t base, view data) {
        bytes out;
        if (data.size() < 56) {
            out.push_back(static_cast<std::uint8_t>(base + data.size()));
        } else {
            const auto len = big_endian(data.size());
            out.push_back(static_cast<std::uint8_t>(base + 55 + len.size()));
            out.insert(out.end(), len.begin(), len.end());
        }
        out.insert(out.end(), data.begin(), data.end());
        return out;
    }

    inline bytes encode_bytes(view data) {
        if (data.size() == 1 && data.front() < 0x80)
            return {data.front()};
        return wrap(0x80, data);
    }

    inline bytes encode_uint(const integer &n) {
        return encode_bytes(big_endian(n));
    }

    inline bytes encode_list(const std::vector<bytes> &items) {
        bytes data;
        for (const auto &encoded : items)
            data.insert(data.end(), encoded.begin(), encoded.end());
        return wrap(0xc0, data);
    }
}    // namespace nil::blueprint::bbf::ethereum_rlp
