//---------------------------------------------------------------------------//
// Copyright (c) 2026 Alloc Init Labs Inc.
//
// MIT License
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.
//---------------------------------------------------------------------------//

#ifndef CRYPTO3_ZK_BQS_CONSTRAINT_SYSTEM_HPP
#define CRYPTO3_ZK_BQS_CONSTRAINT_SYSTEM_HPP

#include <algorithm>
#include <cstddef>
#include <limits>
#include <stdexcept>
#include <utility>
#include <vector>

#include <nil/crypto3/math/linear_combination.hpp>
#include <nil/crypto3/math/linear_variable.hpp>

namespace nil::crypto3::zk::snark {

    /**
     * One row of a Boolean quadratic system.
     * A row has one or more ordered pairs (a, b). Their products a(w) * b(w) sum to w[0] * c(w).
     * Sparse term indices address witness slots directly, including slot zero.
     */
    template<typename FieldType>
    struct bqs_constraint {
        using field_type = FieldType;
        using variable_type = math::linear_variable<field_type>;
        using linear_combination_type =
            math::linear_combination<variable_type, math::assignment_layout::explicit_constant>;
        using product_type = std::pair<linear_combination_type, linear_combination_type>;

        std::vector<product_type> products;
        linear_combination_type c;

        bool operator==(const bqs_constraint &other) const = default;
    };

    template<typename FieldType>
    struct bqs_constraint_system {
        using field_type = FieldType;
        using field_value_type = typename field_type::value_type;
        using constraint_type = bqs_constraint<field_type>;
        using linear_combination_type = typename constraint_type::linear_combination_type;

        // The N unknowns occupy slots 1 through N. Slot zero holds the constant one.
        std::size_t unknowns = 0;
        std::vector<constraint_type> constraints;

        std::size_t num_variables() const {
            return unknowns;
        }

        std::size_t num_constraints() const {
            return constraints.size();
        }

        std::size_t max_products_per_constraint() const {
            std::size_t maximum = 0;
            for (const auto &row : constraints) {
                maximum = std::max(maximum, row.products.size());
            }
            return maximum;
        }

        // On normalized sparse rows each stored term is exactly one nonzero matrix coefficient.
        std::size_t num_stored_coefficients() const {
            std::size_t count = 0;
            for (const auto &row : constraints) {
                count += row.c.terms.size();
                for (const auto &[a, b] : row.products) {
                    count += a.terms.size() + b.terms.size();
                }
            }
            return count;
        }

        /** Check the raw indices, including terms that would vanish during normalization. */
        bool is_valid() const {
            if (unknowns == std::numeric_limits<std::size_t>::max()) {
                return false;
            }
            const auto in_range = [this](const linear_combination_type &form) {
                return std::all_of(form.begin(), form.end(),
                                   [this](const auto &term) { return term.index <= unknowns; });
            };
            for (const auto &row : constraints) {
                if (row.products.empty() || !in_range(row.c)) {
                    return false;
                }
                for (const auto &[a, b] : row.products) {
                    if (!in_range(a) || !in_range(b)) {
                        return false;
                    }
                }
            }
            return true;
        }

        /** Check the Boolean witness and evaluate every row over the coefficient field. */
        bool is_satisfied(const std::vector<field_value_type> &witness) const {
            if (!is_valid() || witness.size() != unknowns + 1 || !witness[0].is_one()) {
                return false;
            }
            if (!std::all_of(witness.begin() + 1, witness.end(),
                             [](const auto &bit) { return bit.is_zero() || bit.is_one(); })) {
                return false;
            }
            // After the Boolean check each linear form is a sum of the selected coefficients.
            const auto evaluate = [&](const linear_combination_type &form) {
                auto sum = field_value_type::zero();
                for (const auto &term : form) {
                    if (witness[term.index].is_one()) {
                        sum += term.coeff;
                    }
                }
                return sum;
            };
            for (const auto &row : constraints) {
                auto sum = field_value_type::zero();
                for (const auto &[a, b] : row.products) {
                    sum += evaluate(a) * evaluate(b);
                }
                if (sum != evaluate(row.c)) {
                    return false;
                }
            }
            return true;
        }

        /** Normalize each form in place, preserving row and product order. */
        void normalize() {
            if (!is_valid()) {
                throw std::invalid_argument("bqs: invalid witness dimension, product count or term index");
            }
            const auto normalize_form = [](linear_combination_type &form) {
                // Reuse the sparse constructor only for forms that need sorting or contain repeated columns.
                const auto unordered = [](const auto &a, const auto &b) { return a.index >= b.index; };
                if (std::adjacent_find(form.begin(), form.end(), unordered) != form.end()) {
                    form = linear_combination_type(form.terms);
                }
                std::erase_if(form.terms, [](const auto &term) { return term.coeff.is_zero(); });
            };
            for (auto &row : constraints) {
                for (auto &[a, b] : row.products) {
                    normalize_form(a);
                    normalize_form(b);
                }
                normalize_form(row.c);
            }
        }

        /** Return a canonical sparse copy. */
        bqs_constraint_system normalized() const {
            auto result = *this;
            result.normalize();
            return result;
        }

        bool operator==(const bqs_constraint_system &other) const = default;
    };

}    // namespace nil::crypto3::zk::snark

#endif    // CRYPTO3_ZK_BQS_CONSTRAINT_SYSTEM_HPP
