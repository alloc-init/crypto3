#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>

namespace nil::blueprint::bbf::nil_ssz {
    inline std::size_t read_offset(std::span<const std::uint8_t> bytes, std::size_t pos) {
        if (pos > bytes.size() || bytes.size() - pos < 4) {
            throw std::invalid_argument("Truncated Nil SSZ offset");
        }
        std::size_t offset = 0;
        for (std::size_t i = 0; i < 4; ++i) {
            offset |= std::size_t(bytes[pos + i]) << (8 * i);
        }
        return offset;
    }

    template<typename Visit>
    void visit_offset(std::size_t pos, std::size_t value, Visit visit) {
        for (std::size_t i = 0; i < 4; ++i) {
            visit(pos + i, static_cast<std::uint8_t>(value >> (8 * i)));
        }
    }

    // SSZ lists of variable-size elements carry one little-endian offset per element.
    template<typename Visit>
    void read_list(std::span<const std::uint8_t> bytes, std::size_t limit, Visit visit) {
        if (bytes.empty()) {
            return;
        }
        auto start = read_offset(bytes, 0);
        const auto count = start / 4;
        if (start % 4 || count == 0 || count > limit || start > bytes.size()) {
            throw std::invalid_argument("Invalid Nil SSZ list length");
        }
        for (std::size_t i = 0; i < count; ++i) {
            const auto end = i + 1 == count ? bytes.size() : read_offset(bytes, 4 * (i + 1));
            if (end < start || end > bytes.size()) {
                throw std::invalid_argument("Invalid Nil SSZ list element offset");
            }
            visit(bytes.subspan(start, end - start));
            start = end;
        }
    }
}    // namespace nil::blueprint::bbf::nil_ssz
