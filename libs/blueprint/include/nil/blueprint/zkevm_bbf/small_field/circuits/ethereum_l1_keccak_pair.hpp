#pragma once

#include <array>
#include <numeric>
#include <stdexcept>
#include <vector>

#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/keccak_f1600.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    // The circuit catalog has three capacities. Byte sources, the stopping
    // block, and both requested digests are instance data for the same gates.
    struct ethereum_keccak_pair_size {
        static constexpr std::size_t rate = 136;
        std::size_t blocks;
        explicit ethereum_keccak_pair_size(std::size_t n = 1) : blocks(n) {
            if (n != 1 && n != 2 && n != 4)
                throw std::invalid_argument("Invalid paired Keccak capacity");
        }
        std::size_t width() const {
            return rate * blocks;
        }
        std::size_t bank() const {
            return 2 * width();
        }
        // Per message: one selector per rate block, 32 digest bytes, and two
        // little-endian bytes per source index (literal or private bank cell).
        std::size_t stride() const {
            return blocks + 32 + 2 * width();
        }
    };

    template<typename Field, GenerationStage stage>
    class ethereum_l1_keccak_pair : public generic_component<Field, stage> {
        using base = generic_component<Field, stage>;
        using permutation = keccak_f1600<Field, stage>;
        using typename base::context_type;

    public:
        using typename base::TYPE;

    private:
        using lanes = typename permutation::input_type;
        using octet = std::array<TYPE, 8>;
        static constexpr auto columns = permutation::witness_columns;
        static constexpr auto rate = ethereum_keccak_pair_size::rate;
        static constexpr std::size_t xor_groups = columns / 3;
        static constexpr std::size_t xor_rows = (8 * rate + xor_groups - 1) / xor_groups;

    public:
        using typename base::table_params;
        static constexpr bool reproducible_setup = true;
        struct input_type {
            std::vector<TYPE> instance, secret;
        };

        static table_params get_minimal_requirements(const ethereum_keccak_pair_size &s) {
            return {columns, 1, 1,
                    2 + 256 + s.bank() +
                        2 * (s.width() + s.blocks * permutation::rows + (s.blocks - 1) * xor_rows + 33)};
        }

        static void allocate_public_inputs(context_type &ctx, input_type &data, const ethereum_keccak_pair_size &s) {
            data.instance.resize(2 * s.stride());
            for (std::size_t i = 0; i < data.instance.size(); ++i)
                ctx.allocate(data.instance[i], 0, i, column_type::public_input);
        }

        ethereum_l1_keccak_pair(context_type &ctx, input_type data, const ethereum_keccak_pair_size &s) :
            base(ctx, false) {
            if constexpr (stage == GenerationStage::assignment) {
                if (data.secret.size() != s.bank())
                    throw std::invalid_argument("Incorrect Keccak byte bank size");
            }
            TYPE zero {};
            this->allocate(zero, 0, 0);
            this->constrain(zero);
            auto index = zero;
            std::size_t row = 1;
            for (std::size_t i = 0; i < 256 + s.bank(); ++i, ++row) {
                if (i)
                    index = index + 1;
                this->allocate(index, 0, row);
                TYPE byte {};
                if constexpr (stage == GenerationStage::assignment)
                    byte = i < 256 ? TYPE(i) : data.secret[i - 256];
                this->allocate(byte, 1, row);
                if (i < 256)
                    this->constrain(byte - index);
            }
            this->lookup_table("ethereum_pair_bytes", {0, 1}, 1, 256 + s.bank());
            std::vector<std::size_t> cols(columns);
            std::iota(cols.begin(), cols.end(), 0);
            for (std::size_t side = 0; side < 2; ++side) {
                const auto pi = side * s.stride();
                std::vector<octet> bits(s.width());
                for (std::size_t j = 0; j < bits.size(); ++j, ++row) {
                    const auto src = pi + s.blocks + 32 + 2 * j;
                    auto lo = local(data.instance[src], 0, row), hi = local(data.instance[src + 1], 1, row);
                    TYPE id = lo + hi * 256, byte {};
                    if constexpr (stage == GenerationStage::assignment) {
                        auto where = static_cast<std::size_t>(id.to_integral());
                        byte = where < 256 ? TYPE(where) : data.secret.at(where - 256);
                    }
                    this->allocate(byte, 2, row);
                    this->lookup({id, byte}, "ethereum_pair_bytes");
                    TYPE packed = 0;
                    for (std::size_t b = 0; b < 8; ++b) {
                        auto &bit = bits[j][b];
                        if constexpr (stage == GenerationStage::assignment)
                            bit = static_cast<unsigned>((byte.to_integral() >> b) & 1);
                        this->allocate(bit, 3 + b, row);
                        this->constrain(bit * (bit - 1));
                        packed += bit * (1u << b);
                    }
                    this->constrain(packed - byte);
                }
                std::vector<lanes> output;
                lanes state;
                for (auto &lane : state)
                    lane.fill(zero);
                for (std::size_t block = 0; block < s.blocks; ++block) {
                    for (std::size_t j = 0; j < 8 * rate; ++j) {
                        auto &v = state[j / 64][j % 64];
                        const auto &m = bits[rate * block + j / 8][j % 8];
                        if (!block)
                            v = m;
                        else {
                            const auto r = row + j / xor_groups, c = 3 * (j % xor_groups);
                            auto a = local(v, c, r), b = local(m, c + 1, r);
                            v = a + b - 2 * a * b;
                            this->allocate(v, c + 2, r);
                        }
                    }
                    if (block)
                        row += xor_rows;
                    auto sub = ctx.subcontext(cols, row, permutation::rows);
                    permutation perm(sub, state);
                    state = std::move(perm.output);
                    output.push_back(state);
                    row += permutation::rows;
                }
                TYPE total = 0;
                for (std::size_t k = 0; k < s.blocks; ++k) {
                    auto flag = local(data.instance[pi + k], k, row);
                    this->constrain(flag * (flag - 1));
                    total += flag;
                }
                this->constrain(total - 1);
                ++row;
                for (std::size_t i = 0; i < 32; ++i, ++row) {
                    TYPE selected = 0;
                    for (std::size_t k = 0; k < s.blocks; ++k) {
                        TYPE packed = 0;
                        for (std::size_t b = 0; b < 8; ++b)
                            packed += local(output[k][i / 8][8 * (i % 8) + b], 9 * k + b, row) * (1u << b);
                        selected += packed * local(data.instance[pi + k], 9 * k + 8, row);
                    }
                    this->constrain(selected - local(data.instance[pi + s.blocks + i], 9 * s.blocks, row));
                }
            }
        }

    private:
        TYPE local(const TYPE &src, std::size_t col, std::size_t row) {
            TYPE v {};
            if constexpr (stage == GenerationStage::assignment)
                v = src;
            this->allocate(v, col, row);
            this->copy_constrain(v, src);
            return v;
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_small_field
