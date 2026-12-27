#pragma once

#include <cstdint>
#include <optional>
#include <span>

#include <nil/crypto3/algebra/curves/secp_k1.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/nil_abi_bytes.hpp>
#include <nil/blueprint/zkevm_bbf/types/ethereum_precompile_result.hpp>

namespace nil::blueprint::bbf {
    namespace nil_verify_signature_detail {
        using curve = nil::crypto3::algebra::curves::secp256k1;
        using point = curve::g1_type<>::value_type;
        using coordinate = curve::base_field_type::value_type;
        using scalar = curve::scalar_field_type::value_type;
        using integer = curve::scalar_field_type::integral_type;
        using bytes_view = std::span<const std::uint8_t>;

        inline integer read_word(std::span<const std::uint8_t, 32> bytes) {
            integer result = 0;
            for (auto byte : bytes)
                result = (result << 8) | byte;
            return result;
        }

        inline std::optional<point> decode_key(bytes_view key) {
            const bool compressed = key.size() == 33 && (key.front() == 2 || key.front() == 3);
            const bool full = key.size() == 65 && (key.front() == 4 || key.front() == 6 || key.front() == 7);
            if (!compressed && !full)
                return std::nullopt;
            const auto x_int = read_word(key.subspan<1, 32>());
            if (x_int >= curve::base_field_type::modulus)
                return std::nullopt;
            const coordinate x(x_int);
            if (compressed) {
                const auto square = x * x * x + 7;
                if (!square.is_square())
                    return std::nullopt;
                auto y = square.sqrt();
                if (static_cast<unsigned>(y.to_integral() & 1) != (key.front() & 1u))
                    y = -y;
                return point(x, y);
            }
            const auto y_int = read_word(key.subspan<33, 32>());
            if (y_int >= curve::base_field_type::modulus ||
                (key.front() != 4 && static_cast<unsigned>(y_int & 1) != (key.front() & 1u)))
                return std::nullopt;
            const point pubkey(x, coordinate(y_int));
            if (!pubkey.is_well_formed())
                return std::nullopt;
            return pubkey;
        }

        inline bool verify(bytes_view calldata) {
            if (calldata.size() < 96)
                return false;
            const auto key = nil_abi_detail::dynamic_bytes(calldata, 0);
            const auto sig = nil_abi_detail::dynamic_bytes(calldata, 64);
            if (!key || !sig || sig->size() != 65)
                return false;
            // The node passes r || s to libsecp256k1 and ignores signature[64].
            const auto r = read_word(sig->first<32>());
            const auto s = read_word(sig->subspan<32, 32>());
            const auto &order = curve::scalar_field_type::modulus;
            if (r == 0 || r >= order || s == 0 || s > order / 2)
                return false;
            const auto pubkey = decode_key(*key);
            if (!pubkey)
                return false;
            const auto z = scalar(read_word(calldata.subspan<32, 32>()));
            const auto inverse_s = scalar(s).inversed();
            const auto check = point::one() * (z * inverse_s) + *pubkey * (scalar(r) * inverse_s);
            return !check.is_zero() && check.to_affine().X.to_integral() % order == r;
        }
    }    // namespace nil_verify_signature_detail

    inline ethereum_paris_detail::precompile_result
        evaluate_nil_verify_signature_precompile(std::span<const std::uint8_t> calldata, std::uint64_t available_gas) {
        constexpr std::uint64_t required_gas = 5000;
        if (available_gas < required_gas)
            return {available_gas, false, {}};
        ethereum_paris_detail::precompile_result result {required_gas, true, ethereum_rlp::bytes(32, 0)};
        result.output.back() = nil_verify_signature_detail::verify(calldata);
        return result;
    }
}    // namespace nil::blueprint::bbf
