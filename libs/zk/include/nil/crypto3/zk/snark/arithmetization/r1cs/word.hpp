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

#ifndef CRYPTO3_ZK_R1CS_WORD_HPP
#define CRYPTO3_ZK_R1CS_WORD_HPP

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <initializer_list>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

#include <boost/multiprecision/integer.hpp>

#include <nil/crypto3/zk/snark/arithmetization/r1cs/arithmetic.hpp>

namespace nil::crypto3::zk::snark {

    /**
     * A fixed-width unsigned integer of checked little-endian bits. Each word keeps a copy
     * of its builder context, so it can outlive a local diagnostic scope. Keep the backing
     * constraint system or assignment storage alive for the entire pass.
     *
     * Binary operators use the left operand's scope. Sequence operations that emit rows
     * in separate statements so both passes append wires in the same order.
     *
     * @code
     * using word = r1cs_word<32, Field>;
     * const auto x = word::from_field(builder, input);
     * const auto mixed = x.rotr(7) ^ x.rotr(18);
     * const auto sigma = mixed ^ (x >> 3);
     * const auto sum = word::add_many(builder, {x, sigma, word::constant(builder, 42u)});
     * builder.assert_equal(sum.pack_le(), output);
     * @endcode
     */
    template<std::size_t Width, typename FieldType, typename ConstraintSystem = r1cs_constraint_system<FieldType>>
        requires(Width > 0)
    class r1cs_word {
    public:
        using field_type = FieldType;
        using builder_type = r1cs_builder<FieldType, ConstraintSystem>;
        using combination_type = typename builder_type::combination_type;
        using bit_type = typename builder_type::bit_type;
        using bit_span = typename builder_type::bit_span;
        using bits_type = std::array<bit_type, Width>;
        static constexpr std::size_t width = Width;

        /** Copy exactly Width live bits. No new wires are allocated. */
        static r1cs_word from_bits(const builder_type &builder, bit_span bits) {
            if (bits.size() != Width) {
                throw std::invalid_argument("Incorrect R1CS word width");
            }
            builder.validate_bits(bits);
            r1cs_word result(builder);
            std::copy_n(bits.begin(), Width, result.bits_.begin());
            return result;
        }

        /** Construct a circuit constant. Reject negative inputs and values that do not fit. */
        template<detail::r1cs_bound Integer>
        static r1cs_word constant(const builder_type &builder, const Integer &input) {
            const auto value = detail::r1cs_integer(input);
            if (value < 0) {
                throw std::invalid_argument("Negative R1CS word constant");
            }
            r1cs_word result(builder);
            if (value != 0) {
                const auto high = boost::multiprecision::msb(value);
                if (high >= Width) {
                    throw std::out_of_range("R1CS constant exceeds word width");
                }
                for (std::size_t i = 0; i <= high; ++i) {
                    result.bits_[i] = bit_type::constant(boost::multiprecision::bit_test(value, i));
                }
            }
            return result;
        }

        /**
         * Constrain x to fit the word. An oversized witness throws std::out_of_range. Words
         * wider than the field use zero extension of the canonical field representative.
         */
        static r1cs_word from_field(const builder_type &builder, combination_type x) {
            r1cs_word result(builder);
            constexpr auto count = std::min(Width, arithmetic_type::field_bits);
            const auto bits = arithmetic_type(result.builder_).unpack_le(std::move(x), count);
            std::copy_n(bits.begin(), count, result.bits_.begin());
            return result;
        }

        const bits_type &bits() const & {
            return bits_;
        }

        bits_type bits() const && {
            return bits_;
        }

        /** Pack a word of at most field_bits bits, enforcing canonicality at full width. */
        combination_type pack_le() const {
            return arithmetic_type(builder_).pack_le(bits_);
        }

        /** Public shifts fill with zero, even when count >= Width. Shifts and rotations only rewire bits. */
        r1cs_word shl(std::size_t count) const {
            builder_.validate_bits(bits_);
            r1cs_word result(builder_);
            if (count < Width) {
                std::copy_n(bits_.begin(), Width - count, result.bits_.begin() + count);
            }
            return result;
        }

        r1cs_word shr(std::size_t count) const {
            builder_.validate_bits(bits_);
            r1cs_word result(builder_);
            if (count < Width) {
                std::copy_n(bits_.begin() + count, Width - count, result.bits_.begin());
            }
            return result;
        }

        r1cs_word operator<<(std::size_t count) const {
            return shl(count);
        }

        r1cs_word operator>>(std::size_t count) const {
            return shr(count);
        }

        r1cs_word rotr(std::size_t count) const {
            builder_.validate_bits(bits_);
            auto result = *this;
            std::rotate(result.bits_.begin(), result.bits_.begin() + count % Width, result.bits_.end());
            return result;
        }

        r1cs_word rotl(std::size_t count) const {
            return rotr(Width - count % Width);
        }

        r1cs_word operator~() const {
            builder_.validate_bits(bits_);
            auto result = *this;
            for (auto &bit : result.bits_) {
                bit = bit.negated();
            }
            return result;
        }

        r1cs_word operator&(const r1cs_word &rhs) const {
            return bitwise(rhs, [&](auto x, auto y) { return builder_.and_bits(x, y); });
        }

        r1cs_word operator|(const r1cs_word &rhs) const {
            return bitwise(rhs, [&](auto x, auto y) { return builder_.or_bits(x, y); });
        }

        r1cs_word operator^(const r1cs_word &rhs) const {
            return bitwise(rhs, [&](auto x, auto y) { return builder_.xor_bits(x, y); });
        }

        /** Return yes or no under a checked guard, emitting any selection gates in yes's scope. */
        static r1cs_word select(bit_type guard, const r1cs_word &yes, const r1cs_word &no) {
            return yes.bitwise(no, [&](auto x, auto y) { return yes.builder_.select(guard, x, y); });
        }

        bit_type is_equal(const r1cs_word &rhs) const {
            const auto different = *this ^ rhs;
            return builder_.or_all(different.bits_).negated();
        }

        bit_type less_than(const r1cs_word &rhs) const {
            return arithmetic_type(builder_).less_than(bits_, rhs.bits_);
        }

        bit_type less_equal(const r1cs_word &rhs) const {
            return arithmetic_type(builder_).less_equal(bits_, rhs.bits_);
        }

        /** Arithmetic operators wrap modulo 2^Width. Saturating operations clamp to [0, 2^Width-1]. */
        r1cs_word wrapping_add(const r1cs_word &rhs) const {
            return from_bits(builder_, arithmetic_type(builder_).add(bits_, rhs.bits_).bits);
        }

        r1cs_word wrapping_subtract(const r1cs_word &rhs) const {
            return from_bits(builder_, arithmetic_type(builder_).subtract(bits_, rhs.bits_).bits);
        }

        r1cs_word wrapping_multiply(const r1cs_word &rhs) const {
            return low_word(builder_, arithmetic_type(builder_).multiply(bits_, rhs.bits_), false);
        }

        r1cs_word operator+(const r1cs_word &rhs) const {
            return wrapping_add(rhs);
        }

        r1cs_word operator-(const r1cs_word &rhs) const {
            return wrapping_subtract(rhs);
        }

        r1cs_word operator*(const r1cs_word &rhs) const {
            return wrapping_multiply(rhs);
        }

        r1cs_word saturating_add(const r1cs_word &rhs) const {
            const auto sum = arithmetic_type(builder_).add(bits_, rhs.bits_);
            auto result = from_bits(builder_, sum.bits);
            result.saturate_if(sum.carry);
            return result;
        }

        r1cs_word saturating_subtract(const r1cs_word &rhs) const {
            const auto diff = arithmetic_type(builder_).subtract(bits_, rhs.bits_);
            auto result = from_bits(builder_, diff.bits);
            for (auto &bit : result.bits_) {
                bit = builder_.and_bits(bit, diff.borrow.negated());
            }
            return result;
        }

        r1cs_word saturating_multiply(const r1cs_word &rhs) const {
            return low_word(builder_, arithmetic_type(builder_).multiply(bits_, rhs.bits_), true);
        }

        /** Sum unsigned words with wrapping or saturation. An empty sequence gives zero. */
        static r1cs_word add_many(const builder_type &builder, std::span<const r1cs_word> words) {
            return sum(builder, words, false);
        }

        static r1cs_word add_many(const builder_type &builder, std::initializer_list<r1cs_word> words) {
            return add_many(builder, std::span {words});
        }

        static r1cs_word saturating_add_many(const builder_type &builder, std::span<const r1cs_word> words) {
            return sum(builder, words, true);
        }

        static r1cs_word saturating_add_many(const builder_type &builder, std::initializer_list<r1cs_word> words) {
            return saturating_add_many(builder, std::span {words});
        }

    private:
        using arithmetic_type = r1cs_arithmetic<FieldType, ConstraintSystem>;

        // Operations on a const word may append to its shared circuit but never change its bits.
        mutable builder_type builder_;
        bits_type bits_ {};

        explicit r1cs_word(const builder_type &builder) : builder_(builder) {
        }

        template<typename Operation>
        r1cs_word bitwise(const r1cs_word &rhs, Operation operation) const {
            builder_.validate_bits(bits_);
            builder_.validate_bits(rhs.bits_);
            r1cs_word result(builder_);
            for (std::size_t i = 0; i < Width; ++i) {
                result.bits_[i] = operation(bits_[i], rhs.bits_[i]);
            }
            return result;
        }

        void saturate_if(bit_type overflow) {
            for (auto &bit : bits_) {
                bit = builder_.or_bits(bit, overflow);
            }
        }

        static r1cs_word low_word(builder_type &builder, bit_span full, bool saturate) {
            auto result = from_bits(builder, full.first(Width));
            if (saturate) {
                result.saturate_if(builder.or_all(full.subspan(Width)));
            }
            return result;
        }

        static r1cs_word sum(builder_type builder, std::span<const r1cs_word> words, bool saturate) {
            if (words.empty()) {
                return r1cs_word(builder);
            }
            bool all_constant = true;
            for (const auto &word : words) {
                builder.validate_bits(word.bits_);
                all_constant = all_constant && std::ranges::all_of(word.bits_, &bit_type::is_constant);
            }

            // The exact sum of k addends fits Width + ceil(log2(k)) bits. Requiring this
            // width to be strictly less than bit_length(p) rules out reduction modulo p.
            const std::size_t extra = std::bit_width(words.size() - 1);
            if (!all_constant && extra > 0 && Width + extra < arithmetic_type::field_bits) {
                arithmetic_type arithmetic(builder);
                std::vector<math::linear_term<typename builder_type::variable_type>> terms;
                for (const auto &word : words) {
                    const auto packed = arithmetic.pack_le(word.bits_);
                    terms.insert(terms.end(), packed.begin(), packed.end());
                }
                const auto full = arithmetic.unpack_le(combination_type {terms}, Width + extra);
                return low_word(builder, full, saturate);
            }

            auto result = from_bits(builder, words.front().bits_);
            for (const auto &word : words.subspan(1)) {
                result = saturate ? result.saturating_add(word) : result.wrapping_add(word);
            }
            return result;
        }
    };

    template<typename FieldType, typename ConstraintSystem = r1cs_constraint_system<FieldType>>
    using r1cs_uint8 = r1cs_word<8, FieldType, ConstraintSystem>;

    template<typename FieldType, typename ConstraintSystem = r1cs_constraint_system<FieldType>>
    using r1cs_uint16 = r1cs_word<16, FieldType, ConstraintSystem>;

    template<typename FieldType, typename ConstraintSystem = r1cs_constraint_system<FieldType>>
    using r1cs_uint32 = r1cs_word<32, FieldType, ConstraintSystem>;

    template<typename FieldType, typename ConstraintSystem = r1cs_constraint_system<FieldType>>
    using r1cs_uint64 = r1cs_word<64, FieldType, ConstraintSystem>;

}    // namespace nil::crypto3::zk::snark

#endif    // CRYPTO3_ZK_R1CS_WORD_HPP
