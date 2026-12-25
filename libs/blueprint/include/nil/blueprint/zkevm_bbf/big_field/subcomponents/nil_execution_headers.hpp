#pragma once

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <limits>
#include <numeric>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

#include <nil/blueprint/zkevm_bbf/types/nil_byte_policy.hpp>
#include <nil/blueprint/bbf/components/hashes/poseidon/plonk/poseidon.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_block_data.hpp>

namespace nil::blueprint::bbf::zkevm_big_field {
    // d67cbbe BlockGenerator.updateGasPrices on a regular shard. The node's
    // scale is trusted chain configuration. Bind the count to the parent header
    // so the binary64 calculation is a fixed setup parameter.
    struct nil_execution_header_shape {
        std::uint32_t shard_id;
        std::uint64_t parent_outbound_count;
        double gas_price_scale;

        unsigned gas_increase() const {
            static_assert(std::numeric_limits<double>::is_iec559 && std::numeric_limits<double>::digits == 53);
            if (shard_id == 0 || shard_id > 65535 || !std::isfinite(gas_price_scale) || gas_price_scale < 0) {
                throw std::invalid_argument(
                    "Nil execution requires a regular shard and a finite nonnegative gas scale");
            }
            const auto increase = std::ceil(static_cast<double>(parent_outbound_count) * gas_price_scale);
            if (increase >= 0x1p64)
                throw std::invalid_argument("Nil gas increase exceeds uint64");
            return static_cast<unsigned>(std::min(increase, 1000.0));
        }
    };

    template<typename FieldType, GenerationStage stage>
    class nil_execution_headers : public generic_component<FieldType, stage> {
        using base = generic_component<FieldType, stage>;
        using hash = components::poseidon<FieldType, stage, nil_byte_policy>;
        using typename base::context_type;

    public:
        using typename base::TYPE;
        using layout = nil_block_data_roots<TYPE>;
        using digest = typename hash::digest_type;
        static constexpr auto size = layout::encoded_size;
        static constexpr std::size_t byte_rows = (size + 31) / 32;
        std::vector<TYPE> parent, current;

        static std::size_t get_rows() {
            return 2 * byte_rows + 2 * hash::get_rows(size) + 35;
        }

        nil_execution_headers(context_type &ctx, std::vector<TYPE> parent_bytes, std::vector<TYPE> current_bytes,
                              const digest &parent_id, const digest &current_id,
                              const nil_execution_header_shape &shape) :
            base(ctx, false), parent(std::move(parent_bytes)), current(std::move(current_bytes)) {
            const auto increase = shape.gas_increase();
            std::vector<std::size_t> columns(hash::witness_columns);
            std::iota(columns.begin(), columns.end(), 0);
            std::size_t row = 0;
            auto bind_header = [&](auto &header, const digest &identity) {
                if constexpr (stage == GenerationStage::constraints)
                    header.resize(size);
                layout::check_size(header.size());
                for (std::size_t i = 0; i < size; ++i) {
                    this->allocate(header[i], i % 32, row + i / 32);
                    this->lookup(header[i], "byte_range_table/full");
                    if (i >= layout::gas_price_offset_position && i < layout::gas_price_start) {
                        this->constrain(header[i] -
                                        layout::gas_price_offset_bytes[i - layout::gas_price_offset_position]);
                    }
                }
                row += byte_rows;
                auto hash_context = ctx.subcontext(columns, row, hash::get_rows(size));
                const auto calculated = hash(hash_context, header).digest;
                row += hash::get_rows(size);
                for (std::size_t i = 0; i < identity.size(); ++i) {
                    if (i < 2) {
                        const auto byte = local(identity[i], i, row);
                        this->constrain(byte - ((shape.shard_id >> (8 * (1 - i))) & 255));
                    } else {
                        this->copy_constrain(calculated[i], identity[i]);
                    }
                }
                ++row;
            };
            bind_header(parent, parent_id);
            bind_header(current, current_id);
            for (std::size_t i = 0; i < parent_id.size(); ++i) {
                this->copy_constrain(parent_id[i], current[layout::previous_block_offset + i]);
            }
            // Both unfolded heights are byte-constrained uint64 values. The Fr
            // equation excludes wraparound from 2^64-1 to zero.
            TYPE delta = 0;
            for (std::size_t i = 8; i-- > 0;) {
                delta = delta * 256 + local(current[i], i, row) - local(parent[i], 8 + i, row);
                this->constrain(parent[layout::receipts_offset - 8 + i] -
                                ((shape.parent_outbound_count >> (8 * i)) & 255));
                this->constrain(current[layout::timestamp_offset + i]);    // BuildBlock writes zero.
            }
            this->constrain(delta - 1);
            // Only the main shard updates the configuration trie.
            for (std::size_t i = 0; i < 32; ++i) {
                this->constrain(current[layout::receipts_offset + 96 + i]);    // ConfigRoot
            }
            const auto below_floor = std::max(101 - static_cast<int>(increase), 0);
            const auto below_cap = 1000 - increase;
            TYPE low_borrow = 0, cap_borrow = 0;
            for (std::size_t i = 0; i < 32; ++i) {
                const auto price = local(parent[layout::gas_price_start + i], 0, row + 1 + i);
                low_borrow =
                    subtract_byte(price, i < 2 ? (below_floor >> (8 * i)) & 255 : 0, low_borrow, 1, row + 1 + i);
                cap_borrow = subtract_byte(price, i < 2 ? (below_cap >> (8 * i)) & 255 : 0, cap_borrow, 4, row + 1 + i);
                if (i >= 2)
                    this->constrain(current[layout::gas_price_start + i]);
            }
            row += 32;
            const TYPE old_low = local(parent[layout::gas_price_start], 8, row) +
                                 256 * local(parent[layout::gas_price_start + 1], 9, row);
            const TYPE new_low = local(current[layout::gas_price_start], 10, row) +
                                 256 * local(current[layout::gas_price_start + 1], 11, row);
            this->constrain(new_low - 100 * low_borrow - 999 * (1 - cap_borrow) -
                            (cap_borrow - low_borrow) * (old_low + increase - 1));
        }

    private:
        TYPE local(const TYPE &source, std::size_t column, std::size_t row) {
            TYPE cell;
            if constexpr (stage == GenerationStage::assignment)
                cell = source;
            this->allocate(cell, column, row);
            this->copy_constrain(cell, source);
            return cell;
        }

        TYPE subtract_byte(const TYPE &byte, unsigned threshold, const TYPE &borrow, std::size_t column,
                           std::size_t row) {
            TYPE difference, next;
            if constexpr (stage == GenerationStage::assignment) {
                int d = static_cast<int>(byte.to_integral()) - static_cast<int>(threshold) - (borrow == 1);
                difference = d < 0 ? d + 256 : d;
                next = d < 0 ? 1 : 0;
            }
            this->allocate(difference, column, row);
            this->allocate(next, column + 1, row);
            this->lookup(difference, "byte_range_table/full");
            this->constrain(next * (next - 1));
            this->constrain(byte - threshold - borrow + 256 * next - difference);
            return next;
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_big_field
