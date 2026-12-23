#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <stdexcept>

#include <nil/crypto3/algebra/fields/babybear/base_field.hpp>

namespace nil::blueprint::bbf {
    struct execution_code_identity {
        std::size_t length;
        std::array<std::uint8_t, 32> keccak;
        static constexpr std::size_t field_count = 17;

        // The small-field bytecode circuit requires its entire table to fit in BabyBear.
        template<typename Value>
        std::array<Value, field_count> fields() const {
            if (length >= crypto3::algebra::fields::babybear::modulus) {
                throw std::invalid_argument("Executed bytecode length exceeds BabyBear encoding");
            }
            std::array<Value, field_count> result;
            result[0] = length;
            for (std::size_t i = 0; i < keccak.size() / 2; ++i) {
                result[1 + i] = std::uint16_t(keccak[2 * i]) * 256 + keccak[2 * i + 1];
            }
            return result;
        }
    };
}    // namespace nil::blueprint::bbf
