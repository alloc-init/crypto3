#pragma once

#include <nil/blueprint/bbf/generic.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/rw_256.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/rw_8.hpp>
#include <nil/blueprint/zkevm_bbf/types/static_call_result.hpp>
#include <nil/blueprint/zkevm_bbf/types/direct_call_addresses.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename Field, GenerationStage stage>
    class static_call_result_table : public generic_component<Field, stage> {
        using base = generic_component<Field, stage>;
        using typename base::TYPE;

    public:
        static constexpr std::size_t columns = 42;
        struct trace_data {
            std::size_t parent {}, child {}, code_id {}, end_rw {}, offset {};
        };

        static_call_result_table(typename base::context_type &ctx, const std::vector<TYPE> &fields,
                                 const trace_data &trace, std::size_t arguments, std::size_t bytes,
                                 evm_execution_protocol protocol) : base(ctx, false) {
            using rw = rw_256_table<Field, stage>;
            auto copy = [&](const TYPE &source, std::size_t col, std::size_t row) {
                TYPE v {};
                if constexpr (stage == GenerationStage::assignment)
                    v = source;
                this->allocate(v, col, row);
                this->copy_constrain(v, source);
                return v;
            };
            auto literal = [&](std::size_t n, std::size_t col, std::size_t row) {
                TYPE v {};
                if constexpr (stage == GenerationStage::assignment)
                    v = n;
                this->allocate(v, col, row);
                this->constrain(v - n);
                return v;
            };
            for (std::size_t i = 0; i < 13; ++i)
                literal(0, i, 0);
            literal(0, 41, 0);
            const auto active = literal(1, 0, 1);
            std::array<TYPE, 5> location {};
            if constexpr (stage == GenerationStage::assignment)
                location = {TYPE(trace.parent), TYPE(trace.child), TYPE(trace.code_id), TYPE(trace.end_rw),
                            TYPE(trace.offset)};
            for (std::size_t i = 0; i < 5; ++i)
                this->allocate(location[i], i + 1, 1);
            const auto &[parent, child, code, end_rw, offset] = location;
            std::array<TYPE, 10> address;
            for (std::size_t i = 0; i < 10; ++i) {
                address[i] = copy(fields.at(i), 13 + i, 1);
                this->lookup(address[i], "chunk_16_bits/full");
            }
            TYPE high {};
            for (std::size_t i = 0; i + 1 < address.size(); ++i)
                high += address[i];
            TYPE above {}, inverse {};
            if constexpr (stage == GenerationStage::assignment) {
                above = high != 0;
                inverse = high == 0 ? TYPE(0) : high.inversed();
            }
            this->allocate(above, 13, 0);
            this->allocate(inverse, 14, 0);
            this->constrain(high * inverse - above);
            this->constrain((1 - above) * high);
            TYPE ordinary = above;
            std::size_t col = 15;
            for (const auto &[first, last] : direct_call_root_intervals(protocol)) {
                TYPE selected {};
                if constexpr (stage == GenerationStage::assignment) {
                    const auto low = address.back().to_integral();
                    selected = high == 0 && low >= first && low <= last;
                }
                this->allocate(selected, col++, 0);
                this->constrain(selected * (selected - 1));
                this->lookup(selected * (address.back() - first), "chunk_16_bits/full");
                this->lookup(selected * (TYPE(last) - address.back()), "chunk_16_bits/full");
                ordinary += selected;
            }
            this->constrain(ordinary - 1);
            this->lookup(rw::call_context_read_only_16_bit_lookup(
                             parent, std::size_t(call_context_field::call_context_address), address),
                         "zkevm_rw_256");
            for (auto field : {call_context_field::calldata_size, call_context_field::call_context_value})
                this->lookup(rw::call_context_read_only_one_chunk_lookup(parent, std::size_t(field), TYPE(0)),
                             "zkevm_rw_256");
            std::vector<TYPE> hash {active, code};
            for (std::size_t i = 0; i < execution_code_identity::field_count; ++i)
                hash.push_back(copy(fields.at(10 + i), 23 + i, 1));
            this->lookup(hash, "keccak_bytecode_hashes");
            this->lookup({TYPE(1), TYPE(0), hash[2], TYPE(0), code}, "zkevm_bytecode");
            for (std::size_t i = 0; i < 6; ++i)
                copy(fields.at(10 + execution_code_identity::field_count + i), 6 + i, 1);
            literal(bytes, 12, 1);
            literal(arguments, 41, 1);
            this->lookup_table("zkevm_static_entry", {0, 1, 2, 3, 6, 7, 8, 41}, 0, 2);
            this->lookup_table("zkevm_static_exit", {0, 2, 4, 9, 10, 11, 12, 5, 1}, 0, 2);
            this->lookup({active, parent, code, copy(fields.at(10 + execution_code_identity::field_count), 40, 1)},
                         "zkevm_executed_static");
            for (std::size_t i = 0; i < arguments; ++i) {
                const auto row = i + 2;
                const auto byte = copy(fields.at(static_call_result::fixed_fields + i), 0, row);
                const auto c = copy(child, 1, row);
                this->lookup(byte, "byte_range_table/full");
                this->lookup(rw_8_table<Field, stage>::calldata_lookup(
                                 c, TYPE(i), c + call_context_readonly_field_amount + i, TYPE(1), byte),
                             "zkevm_rw_8");
            }
            for (std::size_t i = 0; i < bytes; ++i) {
                const auto row = i + arguments + 2;
                const auto byte = copy(fields.at(static_call_result::fixed_fields + arguments + i), 0, row);
                const auto p = copy(parent, 1, row), start = copy(offset, 2, row), counter = copy(end_rw, 3, row);
                this->lookup(byte, "byte_range_table/full");
                this->lookup(
                    rw_8_table<Field, stage>::memory_lookup(p, start + i, counter + 1 + bytes + i, TYPE(1), byte),
                    "zkevm_rw_8");
            }
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_small_field
