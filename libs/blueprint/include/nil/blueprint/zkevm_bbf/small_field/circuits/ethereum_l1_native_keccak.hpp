#pragma once

#include <algorithm>
#include <array>
#include <compare>
#include <stdexcept>
#include <map>
#include <numeric>
#include <vector>
#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/keccak_f1600.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    enum class keccak_source { literal, instance, witness };
    struct keccak_byte_ref {
        keccak_source source;
        std::size_t index;
        auto operator<=>(const keccak_byte_ref &) const = default;
    };
    struct keccak_message_shape {
        std::size_t digest_start;
        std::vector<keccak_byte_ref> message;
    };

    // A block is identified by its incoming sponge and its 136 source cells. A
    // shared prefix in two trie nodes therefore uses the same permutation gates.
    struct native_keccak_shape {
        static constexpr std::size_t rate = 136;
        using block = std::array<keccak_byte_ref, rate>;
        std::size_t public_bytes {}, private_bytes {};
        std::vector<std::pair<std::size_t, block>> steps;
        std::vector<std::pair<std::size_t, std::size_t>> outputs;

        void set_messages(const std::vector<keccak_message_shape> &messages) {
            steps.clear();
            outputs.clear();
            std::map<std::pair<std::size_t, block>, std::size_t> seen;
            for (const auto &[offset, message] : messages) {
                if (offset > public_bytes || public_bytes - offset < 32)
                    throw std::invalid_argument("Digest outside public inputs");
                // The pad byte and final bit occasionally occupy the same byte.
                auto bytes = message;
                bytes.push_back({keccak_source::literal, 1});
                bytes.resize((message.size() / rate + 1) * rate, {keccak_source::literal, 0});
                bytes.back().index |= 128;
                std::size_t parent = 0;
                for (std::size_t i = 0; i < bytes.size(); i += rate) {
                    block sources;
                    std::copy_n(bytes.begin() + i, rate, sources.begin());
                    const auto key = std::make_pair(parent, sources);
                    auto [it, fresh] = seen.emplace(key, steps.size() + 1);
                    if (fresh)
                        steps.push_back(key);
                    parent = it->second;
                }
                outputs.emplace_back(parent, offset);
            }
        }
    };

    template<typename Field, GenerationStage stage, keccak_f1600_layout layout = keccak_f1600_layout::original_v1>
    class ethereum_l1_native_keccak : public generic_component<Field, stage> {
        using base = generic_component<Field, stage>;
        using permutation = keccak_f1600<Field, stage, layout>;
        using typename base::context_type;

    public:
        using typename base::table_params;
        using typename base::TYPE;
        using octet = std::array<TYPE, 8>;
        using lanes = typename permutation::input_type;
        static constexpr bool reproducible_setup = true;
        struct input_type {
            std::vector<TYPE> instance, secret;
        };
        static constexpr auto columns = permutation::witness_columns;
        static constexpr std::size_t byte_groups = columns / 9;
        static constexpr std::size_t xor_groups = columns / 3;
        static table_params get_minimal_requirements(const native_keccak_shape &s) {
            const auto decomposed = (s.public_bytes + s.private_bytes + byte_groups - 1) / byte_groups;
            const auto absorption = (8 * s.rate + xor_groups - 1) / xor_groups;
            return {
                columns, 1, 1,
                std::max({std::size_t(257), s.public_bytes + 1,
                          2 + decomposed + (absorption + permutation::rows) * s.steps.size() + 32 * s.outputs.size()})};
        }
        static void allocate_public_inputs(context_type &ctx, input_type &data, const native_keccak_shape &s) {
            data.instance.resize(s.public_bytes);
            for (std::size_t i = 0; i < s.public_bytes; ++i)
                ctx.allocate(data.instance[i], 0, i, column_type::public_input);
        }

        ethereum_l1_native_keccak(context_type &ctx, input_type data, const native_keccak_shape &s) : base(ctx, false) {
            if constexpr (stage == GenerationStage::constraints)
                data.secret.resize(s.private_bytes);
            if (data.secret.size() != s.private_bytes || data.instance.size() != s.public_bytes)
                throw std::invalid_argument("Incorrect Keccak witness dimensions");
            TYPE zero {}, one {};
            if constexpr (stage == GenerationStage::assignment)
                one = 1;
            this->allocate(zero, 0, 0);
            this->allocate(one, 1, 0);
            this->constrain(zero);
            this->constrain(one - 1);
            std::vector<octet> bits(s.public_bytes + s.private_bytes);
            for (std::size_t i = 0; i < bits.size(); ++i) {
                const auto row = 1 + i / byte_groups, col = (i % byte_groups) * 9;
                TYPE byte {};
                if constexpr (stage == GenerationStage::assignment)
                    byte = i < s.public_bytes ? data.instance[i] : data.secret[i - s.public_bytes];
                this->allocate(byte, col, row);
                if (i < s.public_bytes)
                    this->copy_constrain(byte, data.instance[i]);
                if (i == 0)
                    this->lookup(byte, "byte_range_table/full");
                TYPE packed = 0;
                for (std::size_t b = 0; b < 8; ++b) {
                    auto &v = bits[i][b];
                    if constexpr (stage == GenerationStage::assignment)
                        v = static_cast<unsigned>((byte.to_integral() >> b) & 1);
                    this->allocate(v, col + 1 + b, row);
                    this->constrain(v * (v - 1));
                    packed += v * (1u << b);
                }
                this->constrain(packed - byte);
            }
            std::size_t row = 1 + (bits.size() + byte_groups - 1) / byte_groups;
            std::vector<std::size_t> cols(columns);
            std::iota(cols.begin(), cols.end(), 0);
            std::vector<lanes> states(1);
            for (auto &lane : states[0])
                lane.fill(zero);
            for (const auto &[parent, sources] : s.steps) {
                auto state = states.at(parent);
                for (std::size_t j = 0; j < 8 * s.rate; ++j) {
                    const auto ref = sources[j / 8];
                    auto &v = state[j / 64][j % 64];
                    const auto &m =
                        ref.source == keccak_source::literal ?
                            ((ref.index >> (j % 8) & 1) ? one : zero) :
                            bits.at(ref.index + (ref.source == keccak_source::witness ? s.public_bytes : 0))[j % 8];
                    if (!parent)
                        v = m;
                    else {
                        const auto r = row + j / xor_groups, c = 3 * (j % xor_groups);
                        auto a = local(v, c, r), b = local(m, c + 1, r);
                        v = a + b - 2 * a * b;
                        this->allocate(v, c + 2, r);
                    }
                }
                if (parent)
                    row += (8 * s.rate + xor_groups - 1) / xor_groups;
                auto sub = ctx.subcontext(cols, row, permutation::rows);
                permutation perm(sub, state);
                states.push_back(std::move(perm.output));
                row += permutation::rows;
            }
            for (auto [state, dest] : s.outputs) {
                for (std::size_t i = 0; i < 32; ++i, ++row) {
                    TYPE packed = 0;
                    for (std::size_t b = 0; b < 8; ++b)
                        packed += local(states.at(state)[i / 8][8 * (i % 8) + b], b, row) * (1u << b);
                    auto out = local(data.instance.at(dest + i), 8, row);
                    this->constrain(packed - out);
                }
            }
        }

    private:
        TYPE local(const TYPE &src, std::size_t c, std::size_t r) {
            TYPE v {};
            if constexpr (stage == GenerationStage::assignment)
                v = src;
            this->allocate(v, c, r);
            this->copy_constrain(v, src);
            return v;
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_small_field
