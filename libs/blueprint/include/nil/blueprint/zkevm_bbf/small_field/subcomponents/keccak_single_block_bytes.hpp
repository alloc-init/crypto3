#pragma once

#include <array>
#include <cstddef>
#include <numeric>
#include <span>
#include <stdexcept>
#include <vector>

#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/keccak_f1600.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    // Keccak-256 for a setup-known byte length strictly below one sponge rate.
    // Exposes the first digest nibble and the compact path byte used by a leaf
    // below an Ethereum root branch.
    template<typename Field, GenerationStage stage>
    class keccak_single_block_bytes : public generic_component<Field, stage> {
        using base = generic_component<Field, stage>;
        using permutation = keccak_f1600<Field, stage>;
        using typename base::context_type;

    public:
        using typename base::TYPE;
        using digest = std::array<TYPE, 32>;
        digest result;
        TYPE first_nibble, leaf_first_byte;
        static constexpr std::size_t witnesses = permutation::witness_columns;
        static std::size_t get_rows(std::size_t bytes) {
            if (bytes >= 136)
                throw std::invalid_argument("Ethereum single-block Keccak input exceeds 135 bytes");
            return 1 + bytes + permutation::rows + 32;
        }

        keccak_single_block_bytes(context_type &ctx, std::span<const TYPE> bytes) : base(ctx, false) {
            get_rows(bytes.size());
            TYPE zero {}, one {};
            if constexpr (stage == GenerationStage::assignment)
                one = 1;
            this->allocate(zero, 0, 0);
            this->allocate(one, 1, 0);
            this->constrain(zero);
            this->constrain(one - 1);
            typename permutation::input_type bits;
            for (std::size_t byte = 0; byte < 200; ++byte) {
                if (byte < bytes.size()) {
                    const auto row = 1 + byte;
                    const auto raw = local(bytes[byte], 8, row);
                    TYPE packed = 0;
                    for (std::size_t b = 0; b < 8; ++b) {
                        TYPE bit {};
                        if constexpr (stage == GenerationStage::assignment)
                            bit = (static_cast<unsigned>(raw.to_integral()) >> b) & 1;
                        this->allocate(bit, b, row);
                        bits[byte / 8][8 * (byte % 8) + b] = bit;
                        packed += (1u << b) * bit;
                    }
                    this->constrain(packed - raw);    // The permutation constrains all input bits.
                } else {
                    for (std::size_t b = 0; b < 8; ++b) {
                        const bool set = (byte == bytes.size() && b == 0) || (byte == 135 && b == 7);
                        bits[byte / 8][8 * (byte % 8) + b] = set ? one : zero;
                    }
                }
            }
            std::vector<std::size_t> columns(witnesses);
            std::iota(columns.begin(), columns.end(), 0);
            auto perm_ctx = ctx.subcontext(columns, 1 + bytes.size(), permutation::rows);
            permutation perm(perm_ctx, bits);
            for (std::size_t i = 0; i < result.size(); ++i) {
                const auto row = 1 + bytes.size() + permutation::rows + i;
                TYPE lo = 0, hi = 0;
                for (std::size_t b = 0; b < 8; ++b) {
                    const auto bit = local(perm.output[i / 8][8 * (i % 8) + b], b, row);
                    (b < 4 ? lo : hi) += (1u << (b % 4)) * bit;
                }
                result[i] = lo + 16 * hi;
                this->allocate(result[i], 8, row);
                if (i == 0) {
                    first_nibble = hi;
                    leaf_first_byte = 0x30 + lo;
                    this->allocate(first_nibble, 9, row);
                    this->allocate(leaf_first_byte, 10, row);
                }
            }
        }

    private:
        TYPE local(const TYPE &source, std::size_t col, std::size_t row) {
            TYPE cell {};
            if constexpr (stage == GenerationStage::assignment)
                cell = source;
            this->allocate(cell, col, row);
            if constexpr (stage == GenerationStage::constraints) {
                using var = typename TYPE::variable_type;
                if (crypto3::zk::snark::expression_is_variable_visitor<var>::is_var(source))
                    this->copy_constrain(cell, source);
                else
                    this->constrain(cell - source);
            }
            return cell;
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_small_field
