#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

#include <nil/blueprint/bbf/generic.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/subcomponents/nil_receipt_summary.hpp>

namespace nil::blueprint::bbf::zkevm_big_field {
    // At d67cbbe Bloom.add uses the low 11 bits of each of the first three
    // big-endian uint16s of a Poseidon digest. Each index is scoped to a receipt.
    template<typename FieldType, GenerationStage stage>
    class nil_receipt_bloom : public generic_component<FieldType, stage> {
        using base = generic_component<FieldType, stage>;
        using typename base::context_type;

    public:
        using typename base::TYPE;
        using digest = std::array<TYPE, 32>;
        static constexpr std::size_t witness_columns = 17;

        // A zero row in each table represents an unset bit or a disabled lookup.
        static std::size_t get_rows(std::size_t receipts, std::size_t preimages) {
            return 2 + receipts * 256 + preimages;
        }

        nil_receipt_bloom(context_type &context, const std::vector<std::vector<TYPE>> &receipts,
                          const std::vector<std::vector<digest>> &hashes) : base(context, false) {
            constexpr auto set_bits = "nil_receipt_bloom_bits";
            constexpr auto events = "nil_receipt_log_bits";
            const std::size_t event_start = 1 + receipts.size() * 256;
            for (std::size_t k = 0; k < 8; ++k) {
                zero(k, 0);
            }
            for (std::size_t k = 0; k < 3; ++k) {
                zero(k, event_start);
            }
            std::size_t event_row = event_start + 1;
            for (std::size_t i = 0; i < receipts.size(); ++i) {
                const auto base_index = std::uint64_t(i) * 2048 + 1;
                for (std::size_t j = 0; j < 256; ++j) {
                    const auto row = 1 + 256 * i + j;
                    const auto byte = local(receipts[i][nil_receipt_layout::bloom_offset + j], 16, row);
                    TYPE reconstructed = 0;
                    TYPE first_bit_index = base_index + 8 * (255 - j);
                    this->allocate(first_bit_index, 0, row, column_type::constant);
                    for (std::size_t k = 0; k < 8; ++k) {
                        TYPE bit;
                        if constexpr (stage == GenerationStage::assignment) {
                            bit = (static_cast<unsigned>(byte.to_integral()) >> k) & 1;
                        }
                        this->allocate(bit, 8 + k, row);
                        this->constrain(bit * (bit - 1));
                        reconstructed += bit * (1u << k);
                        TYPE selected = bit * (first_bit_index + k);
                        this->allocate(selected, k, row);
                        this->lookup(selected, events);
                    }
                    this->constrain(byte - reconstructed);
                }
                for (const auto &hash : hashes[i]) {
                    TYPE start = base_index;
                    this->allocate(start, 0, event_row, column_type::constant);
                    for (std::size_t k = 0; k < 3; ++k) {
                        const auto hi = local(hash[2 * k], 3 + k, event_row);
                        const auto lo = local(hash[2 * k + 1], 6 + k, event_row);
                        TYPE quotient, rem;
                        if constexpr (stage == GenerationStage::assignment) {
                            auto byte = static_cast<unsigned>(hi.to_integral());
                            quotient = byte >> 3;
                            rem = byte & 7;
                        }
                        this->allocate(quotient, 9 + k, event_row);
                        this->allocate(rem, 12 + k, event_row);
                        // Ranging q and 8*q bounds it to [0,31]; similarly r to [0,7].
                        this->lookup(quotient, "byte_range_table/full");
                        this->lookup(8 * quotient, "byte_range_table/full");
                        this->lookup(rem, "byte_range_table/full");
                        this->lookup(32 * rem, "byte_range_table/full");
                        this->constrain(hi - 8 * quotient - rem);
                        TYPE position = start + rem * 256 + lo;
                        this->allocate(position, k, event_row);
                        this->lookup(position, set_bits);
                    }
                    ++event_row;
                }
            }
            this->multi_lookup_table(set_bits, {{0}, {1}, {2}, {3}, {4}, {5}, {6}, {7}}, 0, event_start);
            this->multi_lookup_table(events, {{0}, {1}, {2}}, event_start, event_row - event_start);
        }

    private:
        TYPE local(const TYPE &source, std::size_t col, std::size_t row) {
            TYPE copy;
            if constexpr (stage == GenerationStage::assignment) {
                copy = source;
            }
            this->allocate(copy, col, row);
            this->copy_constrain(copy, source);
            return copy;
        }

        void zero(std::size_t col, std::size_t row) {
            TYPE value = 0;
            this->allocate(value, col, row);
            this->constrain(value);
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_big_field
