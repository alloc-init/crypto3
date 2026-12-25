#pragma once

#include <array>
#include <cstddef>
#include <functional>
#include <stdexcept>
#include <vector>

#include <nil/crypto3/zk/snark/systems/plonk/placeholder/proof.hpp>

namespace nil::blueprint::components::detail {
    // The four log-derivative lookup identities occupy F[3] through F[6] in Placeholder.
    template<typename Ops, typename ConstraintSystem>
    std::array<typename Ops::var, 4> lookup_identities(Ops &ops, const ConstraintSystem &cs,
                                                       std::size_t permutation_parts, typename Ops::var lagrange_0,
                                                       typename Ops::var q_last, typename Ops::var q_blind,
                                                       typename Ops::var theta, typename Ops::var alpha,
                                                       typename Ops::var h_challenge, typename Ops::var g_challenge) {
        using crypto3::zk::snark::LOOKUP_BATCH;
        using crypto3::zk::snark::PERMUTATION_BATCH;
        using var = typename Ops::var;
        using source_var = typename ConstraintSystem::variable_type;
        using value_type = typename ConstraintSystem::field_type::value_type;

        const auto zero = ops.constant(value_type::zero());
        if (cs.lookup_gates().empty()) {
            return {zero, zero, zero, zero};
        }
        const auto one = ops.constant(value_type::one());
        const auto selector = [&](std::size_t index) {
            return ops.column(source_var(index, 0, true, source_var::column_type::selector));
        };
        // Both tuple compression and the H and G identities start at challenge^1.
        const auto weighted_sum = [&](const auto &terms, var challenge, auto read) -> var {
            if (terms.empty()) {
                return zero;
            }
            auto result = read(terms.back());
            for (std::size_t i = terms.size() - 1; i > 0; --i) {
                const auto shifted = ops.mul(challenge, result);
                result = ops.add(read(terms[i - 1]), shifted);
            }
            return ops.mul(challenge, result);
        };
        const auto compress = [&](var tag, std::size_t table_id, const auto &tuple, auto read) {
            const auto values = weighted_sum(tuple, theta, read);
            return ops.mul(tag, ops.add(ops.constant(value_type(table_id)), values));
        };

        // U follows the permutation polynomials, then all H inputs and all G table options.
        const auto u = ops.polynomial(PERMUTATION_BATCH, permutation_parts);
        const auto u_shifted = ops.polynomial(PERMUTATION_BATCH, permutation_parts, 1);
        std::size_t next = permutation_parts + 1;
        auto sum_h_g = zero;
        std::vector<var> h_terms, g_terms;
        for (const auto &gate : cs.lookup_gates()) {
            const auto tag = selector(gate.tag_index);
            for (const auto &constraint : gate.constraints) {
                const auto input = compress(tag, constraint.table_id, constraint.lookup_input,
                                            [&](const auto &expr) { return ops.evaluate(expr); });
                const auto h = ops.polynomial(PERMUTATION_BATCH, next++);
                sum_h_g = ops.add(sum_h_g, h);
                h_terms.push_back(ops.add(ops.mul(h, ops.sub(alpha, input)), one));
            }
        }

        std::size_t table_id = 0;
        for (const auto &table : cs.lookup_tables()) {
            ++table_id;
            const auto tag = selector(table.tag_index);
            for (const auto &option : table.lookup_options) {
                if (option.size() != table.columns_number) {
                    throw std::invalid_argument("Invalid Placeholder lookup table width");
                }
                const auto value = compress(tag, table_id, option, [&](const source_var &column) {
                    return ops.column(source_var(column.index, 0, true, column.type));
                });
                const auto g = ops.polynomial(PERMUTATION_BATCH, next++);
                const auto count = ops.polynomial(LOOKUP_BATCH, g_terms.size());
                sum_h_g = ops.add(sum_h_g, g);
                g_terms.push_back(ops.sub(ops.mul(g, ops.sub(alpha, value)), count));
            }
        }

        const auto h = weighted_sum(h_terms, h_challenge, std::identity {});
        const auto g = weighted_sum(g_terms, g_challenge, std::identity {});
        const auto delta = ops.sub(ops.sub(u_shifted, u), sum_h_g);
        const auto negative_mask = ops.sub(ops.add(q_last, q_blind), one);
        return {ops.add(h, g), ops.mul(lagrange_0, u), ops.mul(q_last, u), ops.mul(negative_mask, delta)};
    }
}    // namespace nil::blueprint::components::detail
