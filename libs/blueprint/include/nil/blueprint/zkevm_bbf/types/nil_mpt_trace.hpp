#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <tuple>
#include <utility>
#include <vector>

#include <nil/blueprint/zkevm_bbf/types/nil_state_path.hpp>
#include <nil/marshalling/field_type.hpp>
#include <nil/marshalling/options.hpp>
#include <nil/marshalling/types/array_list.hpp>
#include <nil/marshalling/types/bundle.hpp>
#include <nil/marshalling/types/integral.hpp>

namespace nil::blueprint::bbf {
    // One account update and one slot update. Values are the node's fixed-width SSZ records.
    struct nil_mpt_trace {
        using word = std::array<std::uint8_t, 32>;

        struct set_proof {
            word key {};
            nil_state_path::proof_bytes path;
        };

        template<std::size_t Width>
        struct update {
            word key {}, root_before {}, root_after {};
            std::array<std::uint8_t, Width> value_before {}, value_after {};
            set_proof proof;
        };

        std::uint64_t trace_idx = 0;
        std::array<std::uint8_t, 20> address {};
        update<nil_smart_contract_layout::encoded_size> account;
        update<32> storage;
    };

    namespace nil_mpt_trace_wire {
        namespace m = nil::marshalling;
        using base = m::field_type<m::option::little_endian>;
        constexpr std::uint32_t format = 0x31544d4e;    // "NMT1" in wire order
        constexpr std::size_t max_depth = 65;
        constexpr std::size_t max_node_size = 73 + 16 * 32;

        template<typename T, std::intmax_t Min, std::intmax_t Max = Min>
        using bounded =
            m::types::integral<base, T, m::option::valid_num_value_range<Min, Max>, m::option::fail_on_invalid<>>;
        template<std::size_t N>
        using fixed = m::types::array_list<base, std::uint8_t, m::option::sequence_fixed_size<N>>;
        template<typename Element, typename Count>
        using list = m::types::array_list<base, Element, m::option::sequence_size_field_prefix<Count>>;
        template<typename... Fields>
        using bundle = m::types::bundle<base, std::tuple<Fields...>>;

        // mpt.Proof.Encode writes the Set operation, key width, key and root-to-leaf SSZ nodes.
        using node = list<std::uint8_t, bounded<std::uint32_t, 1, max_node_size>>;
        using path = list<node, bounded<std::uint8_t, 1, max_depth>>;
        using proof = bundle<bounded<std::uint32_t, 1>, bounded<std::uint8_t, 32>, fixed<32>, path>;
        template<std::size_t Width>
        using update = bundle<fixed<32>, fixed<32>, fixed<32>, fixed<Width>, fixed<Width>, proof>;
        using message = bundle<bounded<std::uint32_t, format>, m::types::integral<base, std::uint64_t>, fixed<20>,
                               update<nil_smart_contract_layout::encoded_size>, update<32>>;

        template<std::size_t N>
        void put(fixed<N> &field, const std::array<std::uint8_t, N> &value) {
            field.value().assign(value.begin(), value.end());
        }

        template<std::size_t N>
        void get(const fixed<N> &field, std::array<std::uint8_t, N> &value) {
            std::copy_n(field.value().begin(), N, value.begin());
        }

        template<std::size_t N>
        void fill(update<N> &dst, const nil_mpt_trace::update<N> &src) {
            auto &[key, before, after, prev, next, set] = dst.value();
            put(key, src.key);
            put(before, src.root_before);
            put(after, src.root_after);
            put(prev, src.value_before);
            put(next, src.value_after);
            auto &[op, width, embedded, nodes] = set.value();
            op.value() = 1;
            width.value() = 32;
            put(embedded, src.proof.key);
            // Validate before the library narrows the sequence sizes to their wire widths.
            if (src.proof.path.empty() || src.proof.path.size() > max_depth)
                throw std::invalid_argument("Invalid Nil Set proof depth");
            for (const auto &raw : src.proof.path) {
                if (raw.empty() || raw.size() > max_node_size)
                    throw std::invalid_argument("Invalid Nil Set node size");
                nodes.value().emplace_back(raw);
            }
        }

        template<std::size_t N>
        void extract(update<N> &src, nil_mpt_trace::update<N> &dst) {
            auto &[key, before, after, prev, next, set] = src.value();
            get(key, dst.key);
            get(before, dst.root_before);
            get(after, dst.root_after);
            get(prev, dst.value_before);
            get(next, dst.value_after);
            auto &[op, width, embedded, nodes] = set.value();
            get(embedded, dst.proof.key);
            for (auto &raw : nodes.value())
                dst.proof.path.emplace_back(std::move(raw.value()));
        }
    }    // namespace nil_mpt_trace_wire

    inline std::vector<std::uint8_t> encode_nil_mpt_trace(const nil_mpt_trace &trace) {
        using namespace nil_mpt_trace_wire;
        message wire;
        auto &[tag, index, address, account, storage] = wire.value();
        tag.value() = format;
        index.value() = trace.trace_idx;
        put(address, trace.address);
        fill(account, trace.account);
        fill(storage, trace.storage);
        std::vector<std::uint8_t> bytes(wire.length());
        auto it = bytes.begin();
        if (wire.write(it, bytes.size()) != m::status_type::success || it != bytes.end())
            throw std::runtime_error("Unable to serialize Nil MPT trace");
        return bytes;
    }

    inline nil_mpt_trace decode_nil_mpt_trace(std::span<const std::uint8_t> bytes) {
        using namespace nil_mpt_trace_wire;
        message wire;
        auto it = bytes.begin();
        if (wire.read(it, bytes.size()) != m::status_type::success || it != bytes.end())
            throw std::invalid_argument("Invalid Nil MPT trace encoding");
        auto &[tag, index, address, account, storage] = wire.value();
        nil_mpt_trace trace;
        trace.trace_idx = index.value();
        get(address, trace.address);
        extract(account, trace.account);
        extract(storage, trace.storage);
        return trace;
    }
}    // namespace nil::blueprint::bbf
