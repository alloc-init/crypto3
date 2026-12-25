#pragma once

#include <bit>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <vector>

#include <nil/blueprint/zkevm_bbf/types/nil_nodes.hpp>
#include <nil/blueprint/zkevm_bbf/types/mpt_common.hpp>

namespace nil::blueprint::bbf {
    using mpt::nil_smart_contract_layout;
    using mpt::nil_state_path_node;

    struct nil_state_path {
        using proof_bytes = std::vector<std::vector<std::uint8_t>>;
        using kind = nil_state_path_node::kind;
        std::vector<nil_state_path_node> nodes;

        void validate(std::size_t value_size) const {
            if (!nil_state_path_node::valid_record_size(value_size) || nodes.empty() || nodes.size() > 65) {
                throw std::invalid_argument("Invalid Nil state membership path length or record size");
            }
            std::size_t depth = 0;
            for (std::size_t i = 0; i < nodes.size(); ++i) {
                const auto &node = nodes[i];
                if ((i + 1 == nodes.size()) != (node.type == kind::leaf)) {
                    throw std::invalid_argument("Nil membership path must terminate at exactly one leaf");
                }
                if (node.type == kind::branch) {
                    if (node.slot >= 16 || std::popcount(node.children) < 2 ||
                        ((node.children >> node.slot) & 1) == 0 || depth == 64) {
                        throw std::invalid_argument("Invalid Nil membership branch");
                    }
                    ++depth;
                } else {
                    if (node.nibbles > 64 - depth ||
                        (node.type != kind::leaf &&
                         (node.type != kind::extension || node.nibbles == 0 || nodes[i + 1].type != kind::branch))) {
                        throw std::invalid_argument("Invalid Nil membership path segment");
                    }
                    depth += node.nibbles;
                }
            }
            if (depth != 64) {
                throw std::invalid_argument("Nil membership proof must consume all 64 key nibbles");
            }
        }

        // Derive the verifier-key shape from node sizes, branch occupancy and
        // selected child slots only. All path bytes and references are witnessed.
        static nil_state_path parse(const proof_bytes &proof, std::span<const std::uint8_t, 32> key,
                                    std::size_t value_size) {
            nil_state_path shape;
            std::size_t depth = 0;
            for (const auto &raw : proof) {
                auto node = nil_state_path_node::parse(raw);
                if (depth > 64 || shape.nodes.size() == 65 || raw.size() != node.encoded_size(value_size))
                    throw std::invalid_argument("Invalid Nil state proof node depth or record size");
                if (node.type == kind::branch) {
                    if (depth >= 64)
                        throw std::invalid_argument("Nil proof branch exceeds key");
                    node.slot = (key[depth / 2] >> (depth % 2 == 0 ? 4 : 0)) & 15;
                    ++depth;
                } else {
                    depth += node.nibbles;
                }
                shape.nodes.push_back(node);
            }
            shape.validate(value_size);
            return shape;
        }
    };

    struct nil_state_membership_shape {
        nil_state_path account;
        std::optional<nil_state_path> storage;
    };
}    // namespace nil::blueprint::bbf
