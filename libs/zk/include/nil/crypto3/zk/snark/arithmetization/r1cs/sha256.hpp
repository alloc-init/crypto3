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

#ifndef CRYPTO3_ZK_R1CS_SHA256_HPP
#define CRYPTO3_ZK_R1CS_SHA256_HPP

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <initializer_list>
#include <limits>
#include <span>
#include <stdexcept>
#include <vector>

#include <nil/crypto3/hash/detail/sha2/sha2_policy.hpp>
#include <nil/crypto3/zk/snark/arithmetization/constraint_satisfaction_problems/r1cs.hpp>

namespace nil::crypto3::zk::snark {

    /**
     * SHA-256 of a constant prefix followed by a fixed number of input bytes.
     * Bytes are in message or digest order, with the least significant bit first within each byte.
     * Wire zero denotes the constant one. Returned wires can be used directly by subsequent gadgets.
     */
    template<typename FieldType>
    class r1cs_sha256 {
    public:
        using field_type = FieldType;
        using value_type = typename field_type::value_type;
        using variable_type = math::linear_variable<field_type>;
        using byte_type = std::array<variable_type, 8>;
        using digest_type = std::array<byte_type, 32>;

        /** Append the constraints, including Booleanity for every input wire allocated by the caller. */
        template<typename ConstraintSystem>
        static digest_type generate_constraints(ConstraintSystem &circuit, std::span<const std::uint8_t> prefix,
                                                std::span<const byte_type> input) {
            return builder<ConstraintSystem>(circuit).hash(prefix, input);
        }

        /**
         * Start with the assignments for exactly the preceding variables, excluding wire zero.
         * Append the intermediate bits in constraint order, returning the same digest wires.
         * The primary and auxiliary assignments must be disjoint. All input spans must
         * remain valid while the auxiliary vector grows.
         */
        static digest_type generate_witness(std::span<const value_type> primary,
                                            r1cs_auxiliary_input<field_type> &auxiliary,
                                            std::span<const std::uint8_t> prefix, std::span<const byte_type> input) {
            const auto less = std::less<> {};
            if (!primary.empty() && !auxiliary.empty() && less(primary.data(), auxiliary.data() + auxiliary.size()) &&
                less(auxiliary.data(), primary.data() + primary.size())) {
                throw std::invalid_argument("Overlapping R1CS assignments");
            }
            return builder<r1cs_constraint_system<field_type>>(primary, auxiliary).hash(prefix, input);
        }

    private:
        using word_type = std::array<variable_type, 32>;
        using state_type = std::array<word_type, 8>;
        using combination_type = math::linear_combination<variable_type>;

        // A round adds up to five 32-bit words. Both sides of its full 35-bit decomposition
        // must fit below the characteristic for field equality to imply integer equality.
        static_assert(field_type::modulus_bits > 35);

        // Both passes follow the same wiring. Only literal bits and wire identities can simplify gates.
        template<typename ConstraintSystem>
        class builder {
            ConstraintSystem *circuit_ = nullptr;
            std::span<const value_type> primary_;
            r1cs_auxiliary_input<field_type> *auxiliary_ = nullptr;
            std::size_t variables_;
            variable_type zero_;

            static std::size_t checked_size(std::size_t primary, std::size_t auxiliary) {
                if (auxiliary >= std::numeric_limits<std::size_t>::max() - primary) {
                    throw std::length_error("SHA-256 variable count overflow");
                }
                return primary + auxiliary;
            }

            variable_type allocate(bool value) {
                // Reserve the implicit constant in the system's exclusive variable bound.
                if (variables_ == std::numeric_limits<std::size_t>::max() - 1) {
                    throw std::length_error("SHA-256 variable count overflow");
                }
                if (circuit_) {
                    ++circuit_->auxiliary_input_size;
                } else {
                    auxiliary_->push_back(value ? value_type::one() : value_type::zero());
                }
                return variable_type {++variables_};
            }

            bool is_literal(variable_type x) const {
                return x.index == 0 || x == zero_;
            }

            bool read(variable_type x) const {
                if (is_literal(x)) {
                    return x.index == 0;
                }
                const auto &value =
                    x.index <= primary_.size() ? primary_[x.index - 1] : (*auxiliary_)[x.index - 1 - primary_.size()];
                if (value != value_type::zero() && value != value_type::one()) {
                    throw std::invalid_argument("SHA-256 input wire is not Boolean");
                }
                return value == value_type::one();
            }

            template<std::size_t N>
            std::array<variable_type, N> literal(std::uint64_t value) const {
                std::array<variable_type, N> result;
                for (std::size_t i = 0; i < N; ++i) {
                    result[i] = (value >> i) & 1 ? variable_type {0} : zero_;
                }
                return result;
            }

            variable_type xor_bits(variable_type x, variable_type y) {
                if (x == y) {
                    return zero_;
                }
                if (x == zero_) {
                    return y;
                }
                if (y == zero_) {
                    return x;
                }
                const auto z = allocate(auxiliary_ && (read(x) != read(y)));
                // For Boolean operands, 2xy = x + y - z fixes z to their XOR.
                if (circuit_) {
                    circuit_->add_constraint(
                        {x * value_type {2}, y, combination_type {x} + combination_type {y} - combination_type {z}});
                }
                return z;
            }

            variable_type select(variable_type choice, variable_type yes, variable_type no) {
                if (yes == no) {
                    return yes;
                }
                if (is_literal(choice)) {
                    return choice.index == 0 ? yes : no;
                }
                const auto out = allocate(auxiliary_ && read(read(choice) ? yes : no));
                if (circuit_) {
                    circuit_->add_constraint({choice, combination_type {yes} - combination_type {no},
                                              combination_type {out} - combination_type {no}});
                }
                return out;
            }

            // The third term is a logical right shift in the message schedule and a rotation in the rounds.
            word_type sigma(const word_type &word, unsigned a, unsigned b, unsigned c, bool shift) {
                word_type result;
                for (unsigned i = 0; i < 32; ++i) {
                    const auto third = shift && i + c >= 32 ? zero_ : word[(i + c) % 32];
                    result[i] = xor_bits(xor_bits(word[(i + a) % 32], word[(i + b) % 32]), third);
                }
                return result;
            }

            word_type sum(std::initializer_list<word_type> words) {
                const bool fixed = std::ranges::all_of(words, [&](const word_type &word) {
                    return std::ranges::all_of(word, [&](variable_type x) { return is_literal(x); });
                });
                std::uint64_t value = 0;
                if (fixed || auxiliary_) {
                    for (const auto &word : words) {
                        for (std::size_t i = 0; i < 32; ++i) {
                            value += std::uint64_t {read(word[i])} << i;
                        }
                    }
                }
                if (fixed) {
                    return literal<32>(value);
                }

                // Constrain the carry bits as well as the low word retained by SHA-256.
                const unsigned width = 32 + std::bit_width(static_cast<unsigned>(words.size() - 1));
                std::vector<math::linear_term<variable_type>> terms;
                if (circuit_) {
                    terms.reserve(32 * words.size() + width);
                    for (const auto &word : words) {
                        for (std::size_t i = 0; i < 32; ++i) {
                            terms.emplace_back(word[i] * value_type {std::uint64_t {1} << i});
                        }
                    }
                }
                word_type low;
                for (unsigned i = 0; i < width; ++i) {
                    const auto bit = allocate((value >> i) & 1);
                    if (i < 32) {
                        low[i] = bit;
                    }
                    if (circuit_) {
                        circuit_->add_constraint({bit, bit, bit});
                        terms.emplace_back(bit * -value_type {std::uint64_t {1} << i});
                    }
                }
                if (circuit_) {
                    circuit_->add_constraint({combination_type {terms}, variable_type {0}, value_type::zero()});
                }
                return low;
            }

            void compress(state_type &state, const std::array<byte_type, 64> &block) {
                // SHA-256 interprets each four-byte group as a big-endian word.
                std::array<word_type, 64> w;
                for (std::size_t i = 0; i < 16; ++i) {
                    for (std::size_t j = 0; j < 4; ++j) {
                        const auto &byte = block[4 * i + 3 - j];
                        std::ranges::copy(byte, w[i].begin() + 8 * j);
                    }
                }
                for (std::size_t i = 16; i < w.size(); ++i) {
                    const auto s0 = sigma(w[i - 15], 7, 18, 3, true);
                    const auto s1 = sigma(w[i - 2], 17, 19, 10, true);
                    w[i] = sum({w[i - 16], s0, w[i - 7], s1});
                }

                auto working = state;
                const auto &constants = block::detail::shacal2_policy<256>::constants;
                for (std::size_t i = 0; i < w.size(); ++i) {
                    const auto &[a, b, c, d, e, f, g, h] = working;
                    word_type choose, majority;
                    for (std::size_t j = 0; j < 32; ++j) {
                        choose[j] = select(e[j], f[j], g[j]);
                        majority[j] = select(xor_bits(a[j], b[j]), c[j], b[j]);
                    }
                    const auto t1 = sum({h, sigma(e, 6, 11, 25, false), choose, literal<32>(constants[i]), w[i]});
                    const auto t2 = sum({sigma(a, 2, 13, 22, false), majority});
                    working = {sum({t1, t2}), a, b, c, sum({d, t1}), e, f, g};
                }
                for (std::size_t i = 0; i < state.size(); ++i) {
                    state[i] = sum({state[i], working[i]});
                }
            }

        public:
            explicit builder(ConstraintSystem &circuit) :
                circuit_(&circuit), variables_(checked_size(circuit.primary_input_size, circuit.auxiliary_input_size)) {
            }

            builder(std::span<const value_type> primary, r1cs_auxiliary_input<field_type> &auxiliary) :
                primary_(primary), auxiliary_(&auxiliary), variables_(checked_size(primary.size(), auxiliary.size())) {
            }

            digest_type hash(std::span<const std::uint8_t> prefix, std::span<const byte_type> input) {
                constexpr auto max_size = std::numeric_limits<std::uint64_t>::max() / 8;
                if (prefix.size() > max_size || input.size() > max_size - prefix.size()) {
                    throw std::length_error("SHA-256 message too large");
                }
                // Check all input wires against the initial allocation before appending any bits.
                for (const auto &byte : input) {
                    for (auto bit : byte) {
                        if (bit.index > variables_) {
                            throw std::invalid_argument("Unallocated SHA-256 input wire");
                        }
                        if (auxiliary_) {
                            (void)read(bit);
                        }
                    }
                }
                zero_ = allocate(false);
                if (circuit_) {
                    circuit_->add_constraint({zero_, variable_type {0}, value_type::zero()});
                    for (const auto &byte : input) {
                        for (auto bit : byte) {
                            circuit_->add_constraint({bit, bit, bit});
                        }
                    }
                }

                state_type state;
                const auto &iv = hashes::detail::sha2_policy<256>::iv_generator {}();
                for (std::size_t i = 0; i < state.size(); ++i) {
                    state[i] = literal<32>(iv[i]);
                }
                // Append the 1 bit, zero padding, and the big-endian 64-bit message length in bits.
                const std::uint64_t size = static_cast<std::uint64_t>(prefix.size()) + input.size();
                const std::uint64_t padded = (size + 9 + 63) & ~std::uint64_t {63};
                for (std::uint64_t base = 0; base < padded; base += 64) {
                    std::array<byte_type, 64> block;
                    for (std::size_t i = 0; i < block.size(); ++i) {
                        const auto pos = base + i;
                        if (pos < prefix.size()) {
                            block[i] = literal<8>(prefix[pos]);
                        } else if (pos < size) {
                            block[i] = input[pos - prefix.size()];
                        } else if (pos >= padded - 8) {
                            block[i] = literal<8>((size * 8) >> (8 * (padded - 1 - pos)));
                        } else {
                            block[i] = literal<8>(pos == size ? 0x80 : 0);
                        }
                    }
                    compress(state, block);
                }
                digest_type digest;
                for (std::size_t i = 0; i < digest.size(); ++i) {
                    std::copy_n(state[i / 4].begin() + 8 * (3 - i % 4), 8, digest[i].begin());
                }
                return digest;
            }
        };
    };

}    // namespace nil::crypto3::zk::snark

#endif    // CRYPTO3_ZK_R1CS_SHA256_HPP
