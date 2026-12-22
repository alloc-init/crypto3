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

#ifndef CRYPTO3_BLUEPRINT_R1CS_COMPONENTS_MLKEM768_SAMPLING_HPP
#define CRYPTO3_BLUEPRINT_R1CS_COMPONENTS_MLKEM768_SAMPLING_HPP

#include <algorithm>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

#include <nil/blueprint/r1cs/components/pubkey/mlkem768/coefficients.hpp>

namespace nil::blueprint::r1cs::components::detail::mlkem {

    inline constexpr std::size_t sample_ntt_draws = 280;
    inline constexpr std::size_t sample_ntt_bytes = 3 * sample_ntt_draws;
    inline constexpr std::size_t sample_cbd_bytes = params::n / 2;

    template<typename Builder>
    class sampler {
        using value_type = typename Builder::value_type;
        using variable_type = typename Builder::variable_type;
        using byte_type = typename Builder::byte_type;
        using combination_type = typename Builder::combination_type;
        using bit_type = typename Builder::bit_type;
        using bit_span = std::span<const bit_type>;
        using polynomial_type = polynomial<Builder>;
        static_assert(arithmetic<typename Builder::field_type>::field_bits > 13);

    public:
        explicit sampler(Builder &builder) : builder_(builder) {
        }

        // FIPS 203 Algorithm 7, with the Appendix B limit on three-byte draws.
        polynomial_type sample_ntt(std::span<const byte_type> bytes) {
            const auto bits = checked_bits(bytes, sample_ntt_bytes);
            const auto zero = builder_.allocate([&] {
                // Detect exhaustion before appending any sampler witness variables.
                std::size_t accepted = 0;
                for (std::size_t i = 0; i < bits.size(); i += 12) {
                    unsigned x = 0;
                    for (std::size_t j = 0; j < 12; ++j) {
                        x |= static_cast<unsigned>(builder_.value(bits[i + j])) << j;
                    }
                    accepted += x < params::q;
                }
                if (accepted < params::n) {
                    throw std::invalid_argument("ML-KEM SampleNTT limit exceeded");
                }
                return value_type::zero();
            });
            builder_.assert_zero(zero);
            const auto result = compact(bits, zero);
            // Require a nonnegative integer slack even when no witness generator is involved.
            decompose(combination_type {result.count} - value_type {params::n},
                      std::bit_width(2 * sample_ntt_draws - params::n));
            polynomial_type output;
            std::ranges::copy(result.coefficients, output.begin());
            return output;
        }

        // FIPS 203 Algorithm 8. Both noise parameters of ML-KEM-768 are 2.
        polynomial_type sample_cbd(std::span<const byte_type> bytes) {
            const auto bits = checked_bits(bytes, sample_cbd_bytes);
            polynomial_type output;
            for (std::size_t i = 0; i < output.size(); ++i) {
                const auto nibble = bit_span {bits}.subspan(4 * i, 4);
                const auto difference =
                    nibble[0].expression() + nibble[1].expression() - nibble[2].expression() - nibble[3].expression();
                // The offset is in [0,4]. Both high bits vanish exactly for negative differences.
                const auto offset = decompose(difference + value_type {2}, 3);
                const auto wrap =
                    combination_type {variable_type {0}} - offset[1].expression() - offset[2].expression();
                output[i] = bind(difference + wrap * value_type {params::q});
            }
            return output;
        }

    private:
        Builder &builder_;

        struct prefix {
            variable_type count;
            // First min(count, n) accepted coefficients in order, followed by zero padding.
            std::vector<variable_type> coefficients;
        };

        std::vector<bit_type> checked_bits(std::span<const byte_type> bytes, std::size_t expected) {
            if (bytes.size() != expected) {
                throw std::invalid_argument("Wrong ML-KEM sampler input length");
            }
            validate_bytes(builder_, bytes);
            std::vector<bit_type> result;
            result.reserve(8 * bytes.size());
            for (const auto &byte : bytes) {
                for (const auto wire : byte) {
                    result.emplace_back(builder_.bit(wire));
                }
            }
            return result;
        }

        variable_type bind(const combination_type &expression) {
            const auto out = builder_.allocate([&] { return builder_.evaluate(expression); });
            builder_.assert_equal(out, expression);
            return out;
        }

        auto decompose(const combination_type &expression, std::size_t width) {
            auto bits = allocate_bits(builder_, width, [&] {
                return static_cast<std::uint64_t>(builder_.evaluate(expression).to_integral());
            });
            builder_.assert_equal(expression, arithmetic(builder_).pack_le(bits));
            return bits;
        }

        prefix candidate(bit_span bits) {
            const auto packed = arithmetic(builder_).pack_le(bits);
            // The 13th bit of x + 4096 - q is one exactly when x >= q.
            const auto shifted = decompose(packed + value_type {4096 - params::q}, 13);
            const auto accepted = builder_.allocate(
                [&] { return builder_.value(shifted.back()) ? value_type::zero() : value_type::one(); });
            builder_.assert_equal(combination_type {accepted} + shifted.back().expression(), variable_type {0});
            const auto coefficient = builder_.multiply(accepted, packed);
            return {accepted, {coefficient}};
        }

        prefix compact(bit_span bits, variable_type zero) {
            const std::size_t length = bits.size() / 12;
            if (length == 1) {
                return candidate(bits);
            }
            const auto split = std::bit_floor(length - 1);
            const auto left = compact(bits.first(12 * split), zero);
            auto right = compact(bits.subspan(12 * split), zero);

            // Shift the right prefix by the full number accepted on the left. This keeps
            // the two supports disjoint, even when an accepted coefficient equals zero.
            auto &merged = right.coefficients;
            merged.resize(std::min(length, params::n), zero);
            const auto offset = decompose(left.count, std::bit_width(split));
            for (std::size_t j = 0; j < offset.size(); ++j) {
                const auto step = std::size_t {1} << j;
                for (std::size_t i = merged.size(); i-- > 0;) {
                    const auto shifted = i >= step ? merged[i - step] : zero;
                    if (shifted != merged[i]) {
                        merged[i] = builder_.select(offset[j], shifted, merged[i]);
                    }
                }
            }
            for (std::size_t i = 0; i < left.coefficients.size(); ++i) {
                merged[i] = bind(combination_type {merged[i]} + left.coefficients[i]);
            }
            const auto count = bind(combination_type {left.count} + right.count);
            return {count, std::move(merged)};
        }
    };
}    // namespace nil::blueprint::r1cs::components::detail::mlkem

#endif    // CRYPTO3_BLUEPRINT_R1CS_COMPONENTS_MLKEM768_SAMPLING_HPP
