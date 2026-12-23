#pragma once

#include <nil/blueprint/zkevm_bbf/types/bn254_precompile_points.hpp>
#include <nil/blueprint/zkevm_bbf/types/ethereum_precompile_result.hpp>
#include <nil/crypto3/algebra/algorithms/pair.hpp>
#include <nil/crypto3/algebra/pairing/alt_bn128.hpp>

namespace nil::blueprint::bbf::ethereum_paris_detail {
    using paris_bn254 = crypto3::algebra::curves::alt_bn128_254;

    inline ethereum_rlp::bytes paris_bn254_encode(const paris_bn254::g1_type<>::value_type &point) {
        ethereum_rlp::bytes output(64, 0);
        if (!point.is_zero()) {
            const auto affine = point.to_affine();
            auto x = affine.X.to_integral();
            auto y = affine.Y.to_integral();
            for (std::size_t i = 0; i < 32; ++i) {
                output[31 - i] = static_cast<std::uint8_t>(x & 255);
                output[63 - i] = static_cast<std::uint8_t>(y & 255);
                x >>= 8;
                y >>= 8;
            }
        }
        return output;
    }

    inline precompile_result paris_curve_precompile(unsigned id, ethereum_rlp::view data, std::uint64_t available) {
        const precompile_result failure {available, false, {}};
        if (id == 6 || id == 7) {
            const std::uint64_t cost = id == 6 ? 150 : 6000;
            if (cost > available)
                return failure;
            auto p = detail::read_alt_bn128_g1_point(data);
            if (!p)
                return failure;
            if (id == 6) {
                const auto q = detail::read_alt_bn128_g1_point(data);
                if (!q)
                    return failure;
                return {cost, true, paris_bn254_encode(*p + *q)};
            }
            const auto scalar = detail::read_zkevm_word(data) % paris_bn254::scalar_field_type::modulus;
            return {cost, true, paris_bn254_encode(*p * scalar)};
        }
        if (id != 8)
            throw std::invalid_argument("Unknown Paris BN254 precompile");

        const auto count = data.size() / 192;
        if (data.size() % 192 != 0 || available < 45000 || count > (available - 45000) / 34000)
            return failure;
        const std::uint64_t cost = 45000 + static_cast<std::uint64_t>(count) * 34000;
        auto product = paris_bn254::gt_type::value_type::one();
        for (std::size_t i = 0; i < count; ++i) {
            const auto p = detail::read_alt_bn128_g1_point(data);
            const auto q = detail::read_alt_bn128_g2_point(data);
            if (!p || !q)
                return failure;
            if (!p->is_zero() && !q->is_zero()) {
                product *= crypto3::algebra::pair<paris_bn254>(*p, *q);
            }
        }
        const auto reduced = crypto3::algebra::final_exponentiation<paris_bn254>(product);
        if (!reduced)
            throw std::logic_error("BN254 final exponentiation failed for a valid group product");
        ethereum_rlp::bytes output(32, 0);
        output.back() = reduced->is_one();
        return {cost, true, std::move(output)};
    }
}    // namespace nil::blueprint::bbf::ethereum_paris_detail
