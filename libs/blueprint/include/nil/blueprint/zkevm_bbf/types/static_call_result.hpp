#pragma once

#include <array>
#include <cstdint>
#include <vector>
#include <nil/blueprint/zkevm_bbf/types/execution_code_identity.hpp>

namespace nil::blueprint::bbf {
    struct static_call_result {
        std::array<std::uint8_t, 20> parent_address {};
        execution_code_identity parent_code;
        std::size_t pc {}, gas_before {}, forwarded {}, resumed_gas {}, success {}, return_size {}, entry_gas {};
        std::vector<std::uint8_t> arguments, copied;
        static constexpr std::size_t return_size_index = 10 + execution_code_identity::field_count + 5;
        static constexpr std::size_t entry_gas_index = return_size_index + 1;
        static constexpr std::size_t fixed_fields = entry_gas_index + 1;

        template<typename Value>
        std::vector<Value> fields() const {
            if (success > 1 || copied.size() > return_size)
                throw std::invalid_argument("Invalid STATICCALL status or returned prefix");
            std::vector<Value> out;
            for (std::size_t i = 0; i < 20; i += 2)
                out.emplace_back(256 * parent_address[i] + parent_address[i + 1]);
            const auto code = parent_code.fields<Value>();
            out.insert(out.end(), code.begin(), code.end());
            for (auto v : {pc, gas_before, forwarded, resumed_gas, success, return_size, entry_gas}) {
                if (v >= crypto3::algebra::fields::babybear::modulus)
                    throw std::invalid_argument("STATICCALL scalar exceeds the public field encoding");
                out.emplace_back(v);
            }
            for (auto byte : arguments)
                out.emplace_back(byte);
            for (auto byte : copied)
                out.emplace_back(byte);
            return out;
        }
    };
}    // namespace nil::blueprint::bbf
