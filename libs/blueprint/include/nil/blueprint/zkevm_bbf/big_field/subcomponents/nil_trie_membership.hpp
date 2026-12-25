#pragma once

#include <array>
#include <numeric>
#include <span>
#include <utility>
#include <vector>

#include <nil/blueprint/zkevm_bbf/types/nil_byte_policy.hpp>
#include <nil/blueprint/bbf/components/hashes/poseidon/plonk/poseidon.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_state_path.hpp>

namespace nil::blueprint::bbf::zkevm_big_field {
    // All three statement inputs are existing cells. Authenticate the entire
    // path, including the selected child of each branch, down to value.
    template<typename FieldType, GenerationStage stage>
    class nil_trie_membership : public generic_component<FieldType, stage> {
        using base = generic_component<FieldType, stage>;
        using hash = components::poseidon<FieldType, stage, nil_byte_policy>;
        using kind = nil_state_path_node::kind;
        using typename base::context_type;

    public:
        using typename base::TYPE;
        using proof_type = std::vector<std::vector<TYPE>>;
        proof_type nodes;    // Authenticated SSZ node cells available to a composing circuit.

        std::array<TYPE, 64> key_nibbles;    // Authenticated key digits for enclosing trie updates.

        static std::size_t get_rows(const nil_state_path &shape, std::size_t value_size) {
            shape.validate(value_size);
            std::size_t rows = 32;    // decompose the key
            for (const auto &node : shape.nodes) {
                const auto size = node.encoded_size(value_size);
                rows += (size + 31) / 32 + node.nibbles / 2 + hash::get_rows(size);
            }
            return rows;
        }

        nil_trie_membership(context_type &context, const nil_state_path &shape, proof_type proof,
                            std::span<const TYPE, 32> root, std::span<const TYPE, 32> key,
                            std::span<const TYPE> value) : base(context, false), nodes(std::move(proof)) {
            shape.validate(value.size());
            if constexpr (stage == GenerationStage::constraints) {
                nodes.resize(shape.nodes.size());
            }
            if (shape.nodes.size() != nodes.size()) {
                throw std::invalid_argument("Nil proof node count differs from verifier shape");
            }
            std::size_t row = 0;
            auto &nibbles = key_nibbles;
            for (std::size_t i = 0; i < key.size(); ++i, ++row) {
                const auto byte = local(key[i], 0, row);
                for (std::size_t j = 0; j < 2; ++j) {
                    auto &nibble = nibbles[2 * i + j];
                    if constexpr (stage == GenerationStage::assignment) {
                        nibble = (byte.to_integral() >> (4 * (1 - j))) & 15;
                    }
                    this->allocate(nibble, 1 + j, row);
                    this->lookup(nibble, "byte_range_table/full");
                    this->lookup(nibble * 16, "byte_range_table/full");
                }
                this->constrain(byte - nibbles[2 * i] * 16 - nibbles[2 * i + 1]);
            }

            std::size_t depth = 0;
            std::vector<std::size_t> columns(hash::witness_columns);
            std::iota(columns.begin(), columns.end(), 0);
            std::span<const TYPE> expected = root;
            for (std::size_t i = 0; i < nodes.size(); ++i) {
                const auto &node = shape.nodes[i];
                auto &bytes = nodes[i];
                const auto size = node.encoded_size(value.size());
                if constexpr (stage == GenerationStage::constraints) {
                    bytes.resize(size);
                }
                if (bytes.size() != size) {
                    throw std::invalid_argument("Nil proof node size differs from verifier shape");
                }
                const auto header = node.header();
                for (std::size_t j = 0; j < size; ++j) {
                    this->allocate(bytes[j], j % 32, row + j / 32);
                    this->lookup(bytes[j], "byte_range_table/full");
                    if (j < header.size()) {
                        this->constrain(bytes[j] - header[j]);
                    }
                }
                row += (size + 31) / 32;
                if (node.type == kind::branch) {
                    this->constrain(nibbles[depth++] - node.slot);
                } else {
                    if (node.nibbles % 2 == 1) {
                        this->copy_constrain(nibbles[depth++], bytes[14]);
                    } else {
                        this->constrain(bytes[14]);
                    }
                    for (std::size_t j = 0; j < node.nibbles / 2; ++j, ++row) {
                        const TYPE packed = local(bytes[15 + j], 0, row);
                        const TYPE high = local(nibbles[depth++], 1, row);
                        const TYPE low = local(nibbles[depth++], 2, row);
                        this->constrain(packed - high * 16 - low);
                    }
                }
                const auto hash_rows = hash::get_rows(size);
                auto hash_context = context.subcontext(columns, row, hash_rows);
                const auto digest = hash(hash_context, bytes).digest;
                for (std::size_t j = 0; j < digest.size(); ++j) {
                    this->copy_constrain(digest[j], expected[j]);
                }
                row += hash_rows;
                expected = std::span<const TYPE>(bytes).subspan(node.payload_offset(),
                                                                node.type == kind::leaf ? value.size() : 32);
            }
            for (std::size_t i = 0; i < value.size(); ++i) {
                this->copy_constrain(expected[i], value[i]);
            }
        }

    private:
        TYPE local(const TYPE &source, std::size_t col, std::size_t row) {
            TYPE cell;
            if constexpr (stage == GenerationStage::assignment) {
                cell = source;
            }
            this->allocate(cell, col, row);
            this->copy_constrain(cell, source);
            return cell;
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_big_field
