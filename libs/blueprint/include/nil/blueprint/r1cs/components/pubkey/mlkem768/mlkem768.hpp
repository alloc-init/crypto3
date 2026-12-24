//---------------------------------------------------------------------------//
// Copyright (c) 2026 Alloc Init Labs Inc.
// Copyright (c) 2026 [[alloc]init]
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

#ifndef CRYPTO3_BLUEPRINT_R1CS_COMPONENTS_MLKEM768_MLKEM768_HPP
#define CRYPTO3_BLUEPRINT_R1CS_COMPONENTS_MLKEM768_MLKEM768_HPP

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

#include <nil/blueprint/r1cs/components/hashes/keccak/keccak.hpp>
#include <nil/blueprint/r1cs/components/pubkey/mlkem768/codec.hpp>
#include <nil/blueprint/r1cs/components/pubkey/mlkem768/polynomial.hpp>
#include <nil/blueprint/r1cs/components/pubkey/mlkem768/sampling.hpp>

namespace nil::blueprint::r1cs::components {

    /**
     * FIPS 203 ML-KEM-768 over byte wires, least significant bit first. Use the same
     * calls on a constraint or streaming builder and on the corresponding witness builder.
     * All input wires must already exist. Outputs can feed subsequent components directly.
     * The prime field must have a modulus larger than 2^40 for the bounded quotient equations.
     *
     * Each matrix entry consumes exactly 280 three-byte SHAKE128 draws. Fewer than 256
     * accepted candidates makes the relation unsatisfiable and throws std::invalid_argument
     * in the witness pass. Discard a partial witness if any operation throws.
     */
    template<typename FieldType>
    class mlkem768 {
        static constexpr std::size_t k = detail::mlkem::params::k;
        static constexpr std::size_t seed_bytes = detail::mlkem::params::seed_bytes;
        static constexpr std::size_t public_key_bytes = detail::mlkem::params::public_key_bytes;
        static constexpr std::size_t du = detail::mlkem::params::du;
        static constexpr std::size_t dv = detail::mlkem::params::dv;
        static constexpr std::size_t capsule_bytes = detail::mlkem::params::n * (k * du + dv) / 8;
        using hash_type = keccak<FieldType>;
        using mode = typename hash_type::mode;

    public:
        using field_type = FieldType;
        using value_type = typename field_type::value_type;
        using variable_type = typename circuit_builder<FieldType>::variable_type;
        using byte_type = typename circuit_builder<FieldType>::byte_type;
        using bytes_view = std::span<const byte_type>;
        using polynomial_type = detail::mlkem::polynomial<circuit_builder<FieldType>>;
        using seed_view = std::span<const byte_type, seed_bytes>;
        using public_key_type = std::array<byte_type, public_key_bytes>;
        using public_key_view = std::span<const byte_type, public_key_bytes>;

        struct encapsulation {
            std::array<byte_type, capsule_bytes> capsule;
            std::array<byte_type, seed_bytes> shared_secret;

            bool operator==(const encapsulation &) const = default;
        };

        /** Derive ek from the first seed d of KeyGen_internal. The other seed z only affects decapsulation. */
        template<typename ConstraintSystem>
        static public_key_type derive_public_key(circuit_builder<FieldType, ConstraintSystem> &builder, seed_view d) {
            // Validate all incoming indices before allocating even the first constant wire.
            detail::mlkem::validate_bytes(builder, d);
            operations ops(builder);
            std::array<byte_type, seed_bytes + 1> input;
            std::ranges::copy(d, input.begin());
            input.back() = ops.constant(k);
            const auto expanded = hash_type::hash(builder, mode::sha3_512, input, 2 * seed_bytes);
            const auto rho = std::span {expanded}.template first<seed_bytes>();
            const auto sigma = std::span {expanded}.template last<seed_bytes>();
            const auto secret = ops.secret_vector(sigma);

            public_key_type key;
            auto out = key.begin();
            for (std::uint8_t i = 0; i < k; ++i) {
                polynomial_vector row;
                for (std::uint8_t j = 0; j < k; ++j) {
                    row[j] = ops.matrix_entry(rho, i, j);
                }
                const auto error = ops.poly.ntt(ops.noise(sigma, k + i));
                const auto product = ops.poly.dot_ntts(row, secret);
                const auto t = ops.poly.add(product, error);
                out = std::ranges::copy(ops.codec.encode_public_key_polynomial(t), out).out;
            }
            std::ranges::copy(rho, out);
            return key;
        }

        /** Encaps_internal(ek, m) with the encapsulation key modulus check and caller-supplied randomness m. */
        template<typename ConstraintSystem>
        static encapsulation encapsulate(circuit_builder<FieldType, ConstraintSystem> &builder, public_key_view key,
                                         seed_view m) {
            detail::mlkem::validate_bytes(builder, key);
            detail::mlkem::validate_bytes(builder, m);
            operations ops(builder);
            polynomial_vector t;
            constexpr auto width = decltype(ops.codec)::polynomial_bytes;
            for (std::size_t i = 0; i < k; ++i) {
                t[i] = ops.codec.decode_public_key_polynomial(key.subspan(i * width).template first<width>());
            }
            const auto h = hash_type::hash(builder, mode::sha3_256, key, seed_bytes);
            std::array<byte_type, 2 * seed_bytes> input;
            std::ranges::copy(m, input.begin());
            std::ranges::copy(h, input.begin() + seed_bytes);
            const auto expanded = hash_type::hash(builder, mode::sha3_512, input, 2 * seed_bytes);
            const auto coins = std::span {expanded}.template last<seed_bytes>();
            const auto y = ops.secret_vector(coins);

            encapsulation result;
            auto out = result.capsule.begin();
            for (std::uint8_t i = 0; i < k; ++i) {
                polynomial_vector column;
                for (std::uint8_t j = 0; j < k; ++j) {
                    column[j] = ops.matrix_entry(key.template last<seed_bytes>(), j, i);
                }
                const auto product = ops.poly.inverse_ntt(ops.poly.dot_ntts(column, y));
                const auto u = ops.poly.add(product, ops.noise(coins, k + i));
                out = std::ranges::copy(ops.codec.template compress<du>(u), out).out;
            }
            const auto product = ops.poly.inverse_ntt(ops.poly.dot_ntts(t, y));
            const auto with_error = ops.poly.add(product, ops.noise(coins, 2 * k));
            const auto message = ops.codec.decode_message(m);
            const auto v = ops.poly.add(with_error, message);
            std::ranges::copy(ops.codec.template compress<dv>(v), out);
            std::copy_n(expanded.begin(), seed_bytes, result.shared_secret.begin());
            return result;
        }

        /** Select the first 256 canonical coefficients from exactly 840 bytes of SHAKE128 output. */
        template<typename ConstraintSystem>
        static polynomial_type sample_ntt(circuit_builder<FieldType, ConstraintSystem> &builder, bytes_view bytes) {
            return detail::mlkem::sampler(builder).sample_ntt(bytes);
        }

        /** Sample a polynomial with eta = 2 from exactly 128 bytes of SHAKE256 output. */
        template<typename ConstraintSystem>
        static polynomial_type sample_cbd(circuit_builder<FieldType, ConstraintSystem> &builder, bytes_view bytes) {
            return detail::mlkem::sampler(builder).sample_cbd(bytes);
        }

    private:
        using polynomial_vector = std::array<polynomial_type, k>;

        template<typename Builder>
        struct operations {
            Builder &builder;
            detail::mlkem::polynomial_arithmetic<Builder> poly;
            detail::mlkem::codec<Builder> codec;
            variable_type zero;

            explicit operations(Builder &builder) :
                builder(builder), poly(builder), codec(builder), zero(builder.materialize(builder.fixed_bit(false))) {
            }

            byte_type constant(std::uint8_t value) const {
                byte_type byte;
                for (std::size_t i = 0; i < byte.size(); ++i) {
                    byte[i] = (value >> i) & 1 ? variable_type {0} : zero;
                }
                return byte;
            }

            polynomial_type matrix_entry(seed_view rho, std::uint8_t row, std::uint8_t column) {
                std::array<byte_type, seed_bytes + 2> input;
                std::ranges::copy(rho, input.begin());
                input[seed_bytes] = constant(column);
                input[seed_bytes + 1] = constant(row);
                const auto bytes = hash_type::hash(builder, mode::shake128, input, detail::mlkem::sample_ntt_bytes);
                return sample_ntt(builder, bytes);
            }

            polynomial_type noise(seed_view seed, std::uint8_t nonce) {
                std::array<byte_type, seed_bytes + 1> input;
                std::ranges::copy(seed, input.begin());
                input.back() = constant(nonce);
                const auto bytes = hash_type::hash(builder, mode::shake256, input, detail::mlkem::sample_cbd_bytes);
                return sample_cbd(builder, bytes);
            }

            polynomial_vector secret_vector(seed_view seed) {
                polynomial_vector secret;
                for (std::uint8_t i = 0; i < k; ++i) {
                    secret[i] = poly.ntt(noise(seed, i));
                }
                return secret;
            }
        };
    };
}    // namespace nil::blueprint::r1cs::components

#endif    // CRYPTO3_BLUEPRINT_R1CS_COMPONENTS_MLKEM768_MLKEM768_HPP
