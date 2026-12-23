#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <stdexcept>
#include <vector>

#include <nil/blueprint/bbf/generic.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_block_data.hpp>

namespace nil::blueprint::bbf::zkevm_big_field {
    // d67cbbe8, nil/internal/types/receipt_encoding.go. TransactionIndex and
    // counts in a Receipt are uint32, despite the uint64 count in BlockData.
    struct nil_receipt_layout {
        static constexpr std::size_t bloom_offset = 17;
        static constexpr std::size_t outbound_index_offset = 281;
        static constexpr std::size_t outbound_count_offset = 285;
        static constexpr std::size_t txn_hash_offset = 293;
        static constexpr std::size_t minimum_size = 377;
    };

    // The caller supplies range-checked receipt bytes already bound to the
    // receipt trie. Covered outbounds precede the node's topology suffix.
    template<typename FieldType, GenerationStage stage>
    class nil_receipt_summary : public generic_component<FieldType, stage> {
        static_assert(FieldType::modulus_bits > 64);
        using base = generic_component<FieldType, stage>;
        using typename base::context_type;

    public:
        using typename base::TYPE;
        using records = std::vector<std::vector<TYPE>>;
        static constexpr std::size_t witness_columns = 26;
        static constexpr std::size_t bloom_size = 256;
        static constexpr std::size_t block_bloom_offset = 272;

        static std::size_t get_rows(std::size_t count) {
            if (count > (std::numeric_limits<std::size_t>::max() - 1) / (1 + bloom_size)) {
                throw std::invalid_argument("Nil receipt summary exceeds the row capacity");
            }
            return 1 + count + (count > 1 ? count * bloom_size : 0);
        }

        nil_receipt_summary(context_type &context, const records &receipts, const std::vector<TYPE> &block_data,
                            std::size_t covered_outbound_count) : base(context, false) {
            nil_block_data_roots<TYPE>::check_size(block_data.size());
            TYPE zero = 0;
            this->allocate(zero, 0, 0);
            this->constrain(zero);
            TYPE end = zero;
            for (std::size_t i = 0; i < receipts.size(); ++i) {
                const auto &receipt = receipts[i];
                if (receipt.size() < nil_receipt_layout::minimum_size) {
                    throw std::invalid_argument("Truncated Nil receipt");
                }
                const auto row = 1 + i;
                const TYPE index = read_u32(receipt, nil_receipt_layout::outbound_index_offset, 0, row);
                const TYPE count = read_u32(receipt, nil_receipt_layout::outbound_count_offset, 4, row);
                this->constrain(index - local(end, 8, row));
                end = index + count;
                this->allocate(end, 9, row);
            }
            this->constrain(end - covered_outbound_count);

            if (receipts.size() < 2) {
                for (std::size_t j = 0; j < bloom_size; ++j) {
                    const TYPE &byte = receipts.empty() ? zero : receipts[0][nil_receipt_layout::bloom_offset + j];
                    this->copy_constrain(byte, block_data[block_bloom_offset + j]);
                }
                return;
            }

            std::array<std::array<TYPE, 8>, bloom_size> blooms {};
            for (std::size_t i = 0; i < receipts.size(); ++i) {
                for (std::size_t j = 0; j < bloom_size; ++j) {
                    const auto row = 1 + receipts.size() + i * bloom_size + j;
                    const TYPE byte = local(receipts[i][nil_receipt_layout::bloom_offset + j], 0, row);
                    TYPE input_byte = 0, output_byte = 0;
                    for (std::size_t k = 0; k < 8; ++k) {
                        TYPE bit;
                        if constexpr (stage == GenerationStage::assignment) {
                            bit = (std::uint64_t(byte.to_integral()) >> k) & 1;
                        }
                        this->allocate(bit, 1 + k, row);
                        this->constrain(bit * (bit - 1));
                        input_byte += bit * (1u << k);
                        TYPE combined = bit;
                        if (i > 0) {
                            const TYPE prev = local(blooms[j][k], 9 + k, row);
                            combined = prev + bit - prev * bit;
                            this->allocate(combined, 17 + k, row);
                        }
                        blooms[j][k] = combined;
                        output_byte += combined * (1u << k);
                    }
                    this->constrain(byte - input_byte);
                    if (i + 1 == receipts.size()) {
                        this->constrain(output_byte - local(block_data[block_bloom_offset + j], 25, row));
                    }
                }
            }
        }

    private:
        TYPE local(const TYPE &source, std::size_t column, std::size_t row) {
            TYPE cell;
            if constexpr (stage == GenerationStage::assignment) {
                cell = source;
            }
            this->allocate(cell, column, row);
            this->copy_constrain(cell, source);
            return cell;
        }

        TYPE read_u32(const std::vector<TYPE> &receipt, std::size_t offset, std::size_t column, std::size_t row) {
            TYPE value = 0;
            for (std::size_t i = 0; i < 4; ++i) {
                value += local(receipt[offset + i], column + i, row) * (std::uint32_t {1} << (8 * i));
            }
            return value;
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_big_field
