//---------------------------------------------------------------------------//
// Copyright (c) 2025 Alexander Vasilyev <mizabrik@nil.foundation>
//
// MIT License
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.
//---------------------------------------------------------------------------//

#ifndef NIL_BLUEPRINT_ZKEVM_INPUT_GENERATORS_PRECOMPILES_
#define NIL_BLUEPRINT_ZKEVM_INPUT_GENERATORS_PRECOMPILES_

#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

#include <boost/log/trivial.hpp>

#include <nil/blueprint/zkevm_bbf/loaders/nil_precompiles.hpp>
#include <nil/blueprint/zkevm_bbf/types/bn254_precompile_points.hpp>
#include <nil/crypto3/algebra/curves/bls12.hpp>
#include <nil/crypto3/algebra/pairing/bls12.hpp>
#include <nil/crypto3/hash/sha2.hpp>
#include <nil/crypto3/zk/commitments/polynomial/kzg.hpp>

namespace nil::blueprint::bbf {
#define ZKEVM_PRECOMPILE_LIST(X) \
    X(kEcRecover, 0x01)          \
    X(kSha2, 0x02)               \
    X(kRipemd160, 0x03)          \
    X(kIdentity, 0x04)           \
    X(kModexp, 0x05)             \
    X(kEcAdd, 0x06)              \
    X(kEcMul, 0x07)              \
    X(kEcPairing, 0x08)          \
    X(kBlake2f, 0x09)            \
    X(kPointEvaluation, 0x0a)

    enum class Precompile : size_t {
#define ZKEVM_PRECOMPILE_ENUM(name, address) name = address,
        ZKEVM_PRECOMPILE_LIST(ZKEVM_PRECOMPILE_ENUM)
#undef ZKEVM_PRECOMPILE_ENUM
    };

    struct PrecompileResult {
        bool success;
        std::uint64_t gas_used;
        std::vector<uint8_t> data;
    };

    template<Precompile precompile>
    PrecompileResult evaluate_precompile(size_t gas, std::span<const uint8_t> input) {
        if constexpr (precompile >= Precompile::kEcRecover && precompile <= Precompile::kBlake2f) {
            auto result = ethereum_paris_detail::paris_precompile(static_cast<unsigned>(precompile), input, gas);
            return {result.success, result.gas, std::move(result.output)};
        }
        BOOST_LOG_TRIVIAL(error) << "precompile 0x" << std::hex << size_t(precompile) << std::dec << " not implemented"
                                 << std::endl;
        throw std::logic_error {"precompile not implemented"};
    }

    namespace detail {
        // https://github.com/supranational/blst/blob/master/README.md#serialization-format
        inline std::optional<crypto3::algebra::curves::bls12_381::g1_type<>::value_type>
            read_kzg_g1_point(std::span<const uint8_t> &input) {
            using crypto3::algebra::curves::bls12_381;
            using BaseField = bls12_381::base_field_type;
            using Params = bls12_381::g1_type<>::params_type;
            using Point = bls12_381::g1_type<>::value_type;
            using crypto3::algebra::curves::detail::subgroup_check;

            // For KZG, input is guaranteed to have proper size
            if (input.size() < 48)
                throw std::logic_error("insufficient input size for KZG precompile");

            auto raw_x = read_big_uint<384>(input);

            // first bit: is compressed
            if (!bit_test(raw_x, 383))
                return std::nullopt;
            bit_unset(raw_x, 383);

            // second bit: is point at infinity (everything else must be 0);
            // it is permmitted to be used in KZG by EIP!
            if (bit_test(raw_x, 382)) {
                bit_unset(raw_x, 382);
                if (!raw_x.is_zero())
                    return std::nullopt;
                return Point::zero();
            }

            // third bit: pick bigger root for y
            bool pick_bigger_root = bit_test(raw_x, 381);
            bit_unset(raw_x, 381);

            if (raw_x >= BaseField::modulus)
                return std::nullopt;
            BaseField::value_type x = raw_x;

            auto y_square = x * x * x + Params::b;    // a = 0
            if (!y_square.is_square())
                return std::nullopt;

            auto y1 = y_square.sqrt();
            auto y2 = -y1;
            bool y1_is_bigger = y1.to_integral() > y2.to_integral();
            auto y = (y1_is_bigger == pick_bigger_root) ? y1 : y2;

            Point p(x, y);
            if (!subgroup_check(p))
                return std::nullopt;
            return p;
        }
    }    // namespace detail

    // EIP-4844
    template<>
    inline PrecompileResult evaluate_precompile<Precompile::kPointEvaluation>(size_t gas,
                                                                              std::span<const uint8_t> input) {
        using namespace detail;
        using namespace crypto3;
        using Curve = algebra::curves::bls12<381>;
        using Point = Curve::g1_type<>::value_type;
        using Field = Curve::base_field_type;
        using Kzg = zk::commitments::kzg<Curve>;
        using zk::algorithms::verify_eval;

        const zkevm_word_type kFieldElementsPerBlob = 4096;
        const zkevm_word_type kBlsModulus = Curve::scalar_field_type::modulus;
        const uint8_t kHashVersion = 0x01;

        size_t gas_fee = 50000;
        if (gas < gas_fee)
            return {0, 0, {}};

        if (input.size() != 192)    // Explicitly checked in EIP
            return {0, gas_fee, {}};

        auto versioned_hash = read_bytes<32>(input);

        auto z = read_zkevm_word(input);
        auto y = read_zkevm_word(input);
        if (z >= Field::modulus || y >= Field::modulus)
            return {0, gas_fee, {}};

        std::array<uint8_t, 32> commitment_hash = hash<hashes::sha2<256>>(input.data(), input.data() + 48);
        commitment_hash[0] = kHashVersion;
        if (versioned_hash != commitment_hash)
            return {0, gas_fee, {}};

        auto commitment = read_kzg_g1_point(input);
        auto proof = read_kzg_g1_point(input);
        if (!commitment || !proof)
            return {0, gas_fee, {}};

        static const Kzg::params_type params {
            {},
            {{0x185cbfee53492714734429b7b38608e23926c911cceceac9a36851477ba4c60b087041de621000edc98edada20c1def2_cppui_modular381,
              0x15bfd7dd8cdeb128843bc287230af38926187075cbfbefa81009a2ce615ac53d2914e5870cb452d2afaaab24f3499f72_cppui_modular381},
             {0x014353bdb96b626dd7d5ee8599d1fca2131569490e28de18e82451a496a9c9794ce26d105941f383ee689bfbbb832a99_cppui_modular381,
              0x1666c54b0a32529503432fcae0181b4bef79de09fc63671fda5ed1ba9bfa07899495346f3d7ac9cd23048ef30d0a154f_cppui_modular381}}};

        if (!verify_eval<Kzg>(params, *proof, {*commitment, z, y}))
            return {0, gas_fee, {}};

        std::vector<uint8_t> result(64);
        export_bits(kFieldElementsPerBlob, result.rbegin() + 32, 8, false);
        export_bits(kBlsModulus, result.rbegin(), 8, false);

        return {1, gas_fee, std::move(result)};
    }

    // Nil's pinned node shares the legacy functions and prices. At the maximum
    // uint64 call gas its MODEXP has a distinct saturated-gas execution path.
    inline PrecompileResult evaluate_nil_legacy_precompile(Precompile precompile, std::uint64_t gas,
                                                           std::span<const uint8_t> input,
                                                           ethereum_paris_detail::precompile_capacity capacity = {}) {
        if (precompile < Precompile::kEcRecover || precompile > Precompile::kBlake2f)
            throw std::invalid_argument("Expected a Nil legacy precompile address from 1 through 9");
        std::array<std::uint8_t, 20> address {};
        address.back() = static_cast<std::uint8_t>(precompile);
        auto result = evaluate_nil_precompile(address, input, gas, capacity);
        return {result.success, result.gas, std::move(result.output)};
    }

    inline PrecompileResult evaluate_precompile(Precompile precompile, size_t gas, std::span<const uint8_t> input) {
        using enum Precompile;

#define ZKEVM_PRECOMPILE_EVALUATE(name, address) \
    case name:                                   \
        return evaluate_precompile<name>(gas, input);

        switch (precompile) {
            ZKEVM_PRECOMPILE_LIST(ZKEVM_PRECOMPILE_EVALUATE)

            default:
                BOOST_LOG_TRIVIAL(error) << "unknown precompile 0x" << std::hex << size_t(precompile) << std::dec
                                         << std::endl;
                throw std::invalid_argument("address is not a precompile");
        }

#undef ZKEVM_PRECOMPILE_EVALUATE
    }

#undef ZKEVM_PRECOMPILE_LIST
}    // namespace nil::blueprint::bbf

#endif    // NIL_BLUEPRINT_ZKEVM_INPUT_GENERATORS_PRECOMPILES_
