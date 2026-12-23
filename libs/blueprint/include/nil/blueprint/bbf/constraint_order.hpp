#pragma once

#include <algorithm>
#include <vector>
#include <nil/crypto3/zk/snark/arithmetization/plonk/constraint.hpp>

namespace nil::blueprint::bbf {
    // A structural key for independently reconstructed circuits. In a lookup
    // tuple the position of each expression is part of the key.
    template<typename Field>
    struct ordered_constraint_id {
        using constraint = crypto3::zk::snark::plonk_constraint<Field>;
        using expr = crypto3::zk::snark::expression<typename constraint::variable_type>;
        std::vector<constraint> inputs;

        explicit ordered_constraint_id(const constraint &c) : inputs {c} {
        }
        explicit ordered_constraint_id(const std::vector<constraint> &c) : inputs(c) {
        }

        template<typename T>
        static int compare(const T &a, const T &b) {
            return a < b ? -1 : (b < a ? 1 : 0);
        }

        static int compare_expression(const expr &a, const expr &b) {
            const auto &left = a.get_expr(), &right = b.get_expr();
            if (const auto order = compare(left.which(), right.which()))
                return order;
            if (left.which() == 0) {
                const auto &x = boost::get<typename expr::term_type>(left);
                const auto &y = boost::get<typename expr::term_type>(right);
                if (const auto order = compare(x.get_coeff(), y.get_coeff()))
                    return order;
                return compare(x.get_vars(), y.get_vars());
            }
            if (left.which() == 1) {
                const auto &x = boost::get<typename expr::pow_operation_type>(left);
                const auto &y = boost::get<typename expr::pow_operation_type>(right);
                if (const auto order = compare(x.get_power(), y.get_power()))
                    return order;
                return compare_expression(x.get_expr(), y.get_expr());
            }
            const auto &x = boost::get<typename expr::binary_arithmetic_operation_type>(left);
            const auto &y = boost::get<typename expr::binary_arithmetic_operation_type>(right);
            if (const auto order = compare(x.get_op(), y.get_op()))
                return order;
            if (const auto order = compare_expression(x.get_expr_left(), y.get_expr_left()))
                return order;
            return compare_expression(x.get_expr_right(), y.get_expr_right());
        }

        bool operator<(const ordered_constraint_id &other) const {
            return std::lexicographical_compare(
                inputs.begin(), inputs.end(), other.inputs.begin(), other.inputs.end(),
                [](const auto &a, const auto &b) { return compare_expression(a, b) < 0; });
        }
    };
}    // namespace nil::blueprint::bbf
