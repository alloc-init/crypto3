#pragma once

#include <array>
#include <cstddef>
#include <nil/blueprint/bbf/generic.hpp>

namespace nil {
    namespace blueprint {
        namespace bbf {
            namespace components {
                // Produce the unique 32-byte big-endian field encoding. Bytewise subtraction
                // enforces the integer bound p-1, and packing identifies the supplied scalar.
                // Occupies four witness columns and advances row by 32.
                template<typename FieldType, GenerationStage stage>
                auto canonical_field_bytes(generic_component<FieldType, stage> &circuit,
                                           const typename generic_component<FieldType, stage>::TYPE &word,
                                           std::size_t &row) {
                    static_assert(FieldType::modulus_bits <= 256);
                    using TYPE = typename generic_component<FieldType, stage>::TYPE;
                    std::array<TYPE, 32> result;
                    TYPE previous_borrow = TYPE(0), sum = TYPE(0);
                    typename FieldType::value_type weight = 1;
                    const auto limit = FieldType::modulus - 1;
                    for (std::size_t i = 0; i < result.size(); ++i, ++row) {
                        const auto max_byte = static_cast<unsigned>((limit >> (8 * i)) & 255);
                        TYPE byte, gap, borrow;
                        if constexpr (stage == GenerationStage::assignment) {
                            const auto value = static_cast<int>((word.to_integral() >> (8 * i)) & 255);
                            const int difference = static_cast<int>(max_byte) - value - (previous_borrow == 1 ? 1 : 0);
                            byte = value;
                            borrow = difference < 0 ? 1 : 0;
                            gap = difference < 0 ? difference + 256 : difference;
                        }
                        circuit.allocate(byte, 0, row);
                        circuit.allocate(gap, 1, row);
                        circuit.allocate(borrow, 2, row);
                        circuit.lookup(byte, "byte_range_table/full");
                        circuit.lookup(gap, "byte_range_table/full");
                        circuit.constrain(borrow * (borrow - 1));
                        circuit.constrain(TYPE(max_byte) - byte - previous_borrow + 256 * borrow - gap);
                        previous_borrow = borrow;
                        sum += byte * weight;
                        circuit.allocate(sum, 3, row);
                        weight *= 256;
                        result[31 - i] = byte;
                    }
                    circuit.constrain(previous_borrow);
                    circuit.copy_constrain(sum, word);
                    return result;
                }
            }
        }
    }
} // namespace nil::blueprint::bbf::components
