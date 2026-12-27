#pragma once

#include <array>
#include <cstddef>

#include <nil/blueprint/bbf/generic.hpp>
#include <nil/crypto3/hash/keccak.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    enum class keccak_f1600_layout { original_v1, compact_v2 };

    template<typename FieldType, GenerationStage stage, keccak_f1600_layout layout = keccak_f1600_layout::original_v1>
    class keccak_f1600 : public generic_component<FieldType, stage> {
        using base = generic_component<FieldType, stage>;
        using base::allocate;
        using base::constrain;
        using base::copy_constrain;
        using policy = crypto3::hashes::detail::keccak_1600_policy<256>;
        using reference = crypto3::hashes::detail::keccak_1600_impl<policy>;

        static constexpr std::size_t axes = 5;
        static constexpr std::size_t lane_count = policy::state_words;
        static constexpr std::size_t bit_count = policy::word_bits;
        static constexpr std::size_t round_count = policy::rounds;
        static constexpr bool compact = layout == keccak_f1600_layout::compact_v2;

        static constexpr std::size_t parity_column = lane_count;
        static constexpr std::size_t shifted_parity_column = parity_column + 2 * axes;
        static constexpr std::size_t delta_column = shifted_parity_column + axes;
        static constexpr std::size_t theta_column = delta_column + (compact ? 0 : axes);
        static constexpr std::size_t permuted_column = theta_column + lane_count;

        static constexpr std::array<std::size_t, lane_count> rho_offsets = {
            0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
        };

    public:
        using typename base::context_type;
        using typename base::table_params;
        using typename base::TYPE;

        // Lanes use x + 5*y. Bits within each lane are least-significant first.
        using input_type = std::array<std::array<TYPE, bit_count>, lane_count>;
        input_type output;

        static constexpr std::size_t witness_columns = permuted_column + lane_count - (compact ? 1 : 0);
        static constexpr std::size_t rows = bit_count * (round_count + 1);

        static constexpr table_params get_minimal_requirements() {
            return {witness_columns, 0, 0, rows};
        }

        keccak_f1600(context_type &context, const input_type &input) : base(context, false) {
            for (std::size_t bit = 0; bit < bit_count; ++bit) {
                for (std::size_t lane = 0; lane < lane_count; ++lane) {
                    auto cell = copy_at(input[lane][bit], lane, row_at(bit, 0));
                    constrain(cell * (cell - 1), "Keccak input is a bit");
                    output[lane][bit] = cell;
                }
            }

            for (std::size_t round = 0; round < round_count; ++round) {
                std::array<std::array<TYPE, bit_count>, axes> parity;
                for (std::size_t bit = 0; bit < bit_count; ++bit) {
                    const auto row = row_at(bit, round + 1);
                    for (std::size_t x = 0; x < axes; ++x) {
                        // Fold five bits with two cubic gates, the same degree used by chi.
                        const auto first_three = assigned(xor_three_bits(output[lane_at(x, 0)][bit],
                                                                         output[lane_at(x, 1)][bit],
                                                                         output[lane_at(x, 2)][bit]),
                                                          parity_column + x, row);
                        parity[x][bit] = assigned(
                            xor_three_bits(first_three, output[lane_at(x, 3)][bit], output[lane_at(x, 4)][bit]),
                            parity_column + axes + x, row);
                    }
                }

                input_type theta;
                for (std::size_t bit = 0; bit < bit_count; ++bit) {
                    const auto row = row_at(bit, round + 1);
                    const auto previous_bit = (bit + bit_count - 1) % bit_count;
                    for (std::size_t x = 0; x < axes; ++x) {
                        auto shifted = copy_at(parity[(x + 1) % axes][previous_bit], shifted_parity_column + x, row);
                        const auto &left = parity[(x + axes - 1) % axes][bit];
                        TYPE delta {};
                        if constexpr (!compact)
                            delta = assigned(xor_bit(left, shifted), delta_column + x, row);
                        for (std::size_t y = 0; y < axes; ++y) {
                            const auto lane = lane_at(x, y);
                            if constexpr (compact)
                                theta[lane][bit] = assigned(xor_three_bits(output[lane][bit], left, shifted),
                                                            theta_column + lane, row);
                            else
                                theta[lane][bit] =
                                    assigned(xor_bit(output[lane][bit], delta), theta_column + lane, row);
                        }
                    }
                }

                for (std::size_t bit = 0; bit < bit_count; ++bit) {
                    const auto row = row_at(bit, round + 1);
                    std::array<TYPE, lane_count> permuted;
                    // Copy the rho and pi inputs onto the chi row.
                    for (std::size_t y = 0; y < axes; ++y) {
                        for (std::size_t x = 0; x < axes; ++x) {
                            const auto lane = lane_at(x, y);
                            const auto destination = lane_at(y, (2 * x + 3 * y) % axes);
                            const auto source_bit = (bit + bit_count - rho_offsets[lane]) % bit_count;
                            if constexpr (compact) {
                                // Rho and pi leave lane (0,0) on this same row.
                                if (lane == 0) {
                                    permuted[0] = theta[0][bit];
                                    continue;
                                }
                            }
                            permuted[destination] = copy_at(theta[lane][source_bit],
                                                            permuted_column + destination - (compact ? 1 : 0), row);
                        }
                    }

                    const bool round_bit = ((reference::round_constants[round] >> bit) & 1u) != 0;
                    for (std::size_t y = 0; y < axes; ++y) {
                        for (std::size_t x = 0; x < axes; ++x) {
                            const auto lane = lane_at(x, y);
                            const auto first = lane_at((x + 1) % axes, y);
                            const auto second = lane_at((x + 2) % axes, y);
                            auto next = xor_bit(permuted[lane], (1 - permuted[first]) * permuted[second]);
                            if (lane == 0 && round_bit) {
                                next = 1 - next;
                            }
                            output[lane][bit] = assigned(next, lane, row);
                        }
                    }
                }
            }
        }

    private:
        static constexpr std::size_t lane_at(std::size_t x, std::size_t y) {
            return x + axes * y;
        }

        // Each bit has consecutive rows for the input and the 24 round outputs.
        static constexpr std::size_t row_at(std::size_t bit, std::size_t step) {
            return bit * (round_count + 1) + step;
        }

        static TYPE xor_bit(const TYPE &a, const TYPE &b) {
            return a + b - 2 * a * b;
        }

        static TYPE xor_three_bits(const TYPE &a, const TYPE &b, const TYPE &c) {
            return c + (1 - 2 * c) * xor_bit(a, b);
        }

        TYPE assigned(TYPE value, std::size_t col, std::size_t row) {
            allocate(value, col, row);
            return value;
        }

        TYPE copy_at(const TYPE &source, std::size_t col, std::size_t row) {
            TYPE cell {};
            if constexpr (stage == GenerationStage::assignment) {
                cell = source;
            }
            allocate(cell, col, row);
            copy_constrain(cell, source);
            return cell;
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_small_field
