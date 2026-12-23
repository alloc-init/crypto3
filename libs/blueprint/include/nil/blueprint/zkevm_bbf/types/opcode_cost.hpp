#pragma once

#include <cstddef>

namespace nil::blueprint::bbf {
    struct storage_write_flags {
        bool clean, equal, was_zero;

        template<typename Word>
        storage_write_flags(const Word &original, const Word &current, const Word &replacement) :
            clean(original == current), equal(current == replacement), was_zero(current == 0) {
        }
    };

    template<typename Amount>
    Amount sload_cost(const Amount &warm) {
        return 100 + 2000 * (1 - warm);
    }

    template<typename Amount>
    Amount sstore_cost(const Amount &cold, const Amount &clean, const Amount &equal, const Amount &was_zero) {
        return 100 + cold * 2100 + clean * (1 - equal) * was_zero * 19900 + clean * (1 - equal) * (1 - was_zero) * 2800;
    }

    template<typename Amount>
    Amount keccak_cost(const Amount &words, const Amount &expansion) {
        return 30 + 6 * words + expansion;
    }

    template<typename Amount>
    Amount log_cost(std::size_t topics, const Amount &length, const Amount &expansion) {
        return 375 * (1 + topics) + 8 * length + expansion;
    }
}    // namespace nil::blueprint::bbf
