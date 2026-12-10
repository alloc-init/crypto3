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

#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <optional>
#include <stdexcept>

#include <nil/crypto3/zk/snark/reductions/groth16_to_bqs/pairing_check.hpp>

namespace nil::crypto3::zk::snark::reductions {

    /** Compile a native BN254 Groth16 statement into Boolean quadratic equations over Fr. */
    class groth16_to_bqs {
    public:
        using statement_type = groth16_bqs_statement;
        using points_type = groth16_bqs_points;
        using lines_type = groth16_bqs_miller_lines;
        using loop_type = groth16_bqs_miller_loop;
        using target_type = groth16_bqs_pairing_check;
        using fp = points_type::fp;
        using system_type = fp::system_type;
        using witness_type = fp::witness_type;
        using proof_type = points_type::proof_type;
        using policy_type = points_type::policy_type;

        enum stage : std::size_t { proof_points, miller_lines, folded_loop, pairing_target, padding };
        static constexpr std::size_t product_limit = fp::product_limit, row_multiple = 11;

        struct stage_dimensions {
            std::size_t unknowns = 0, rows = 0, widest_row = 0, batches = 0;
            bool operator==(const stage_dimensions &) const = default;
        };

        struct witness_layout {
            points_type points;
            lines_type lines;
            loop_type loop;
            target_type target;
        };

        class compiled_statement {
            friend class groth16_to_bqs;
            compiled_statement() = default;
            witness_layout layout_;
            system_type point_rows_;
            std::array<stage_dimensions, 5> stages_ {};
            std::size_t logical_rows_ = 0;

            // One setup operation precedes the ordered G2 lines. Every later batch is one class product.
            const fp::modular_operation &operation(stage part, std::size_t index) const {
                switch (part) {
                    case miller_lines:
                        return index == 0 ? layout_.lines.setup : layout_.lines.steps[index - 1].checks;
                    case folded_loop:
                        return layout_.loop.operations[index].checks;
                    case pairing_target:
                        return layout_.target.products[index].checks;
                    default:
                        throw std::logic_error("expected a modular Groth16 operation");
                }
            }

        public:
            const witness_layout &layout() const {
                return layout_;
            }
            const auto &stages() const {
                return stages_;
            }
            std::size_t num_variables() const {
                return layout_.target.required_witness_size - 1;
            }
            std::size_t logical_rows() const {
                return logical_rows_;
            }
            std::size_t num_constraints() const {
                return logical_rows_ + stages_[padding].rows;
            }
            std::size_t max_products_per_constraint() const {
                return std::max_element(stages_.begin(), stages_.end(),
                                        [](const auto &a, const auto &b) { return a.widest_row < b.widest_row; })
                    ->widest_row;
            }

            // Materialize canonical sparse rows for Task 2 in stage and batch order. All batches
            // use the final witness dimension, including the optional one-product zero padding rows.
            system_type batch(stage part, std::size_t index) const {
                if (index >= stages_.at(part).batches) {
                    throw std::out_of_range("Groth16 BQS batch index");
                }
                if (part == proof_points) {
                    return point_rows_;
                }
                system_type rows {num_variables(), {}};
                if (part == padding) {
                    rows.constraints.resize(stages_[padding].rows);
                    for (auto &row : rows.constraints) {
                        row.products.emplace_back();
                    }
                    return rows;
                }
                fp::expand_modular(rows, operation(part, index));
                rows.normalize();
                return rows;
            }

            // Check the actual public rows, retaining only one batch of coefficients in memory.
            bool is_satisfied(const witness_type &witness) const {
                if (witness.size() != num_variables() + 1) {
                    return false;
                }
                for (auto part : {proof_points, miller_lines, folded_loop, pairing_target, padding}) {
                    for (std::size_t i = 0; i < stages_[part].batches; ++i) {
                        if (!batch(part, i).is_satisfied(witness)) {
                            return false;
                        }
                    }
                }
                return true;
            }
        };

        // The public statement alone fixes every slot, integer bound, coefficient and row order.
        // Keep the large modular rows as lossless recipes until a consumer requests their batch.
        static std::optional<compiled_statement> compile(const statement_type::verification_key_type &key,
                                                         const statement_type::primary_input_type &inputs,
                                                         policy_type policy = policy_type::allow_identity) {
            const auto st = statement_type::prepare(key, inputs, policy);
            if (!st) {
                return std::nullopt;
            }
            compiled_statement result;
            auto &layout = result.layout_;
            auto &rows = result.point_rows_;
            layout.points = points_type::constrain(rows, policy);
            rows.normalize();
            result.stages_[proof_points] = {rows.unknowns, rows.num_constraints(), rows.max_products_per_constraint(),
                                            1};

            constexpr auto compact = fp::modular_output::compact;
            const auto discard = [](const auto &...) { };
            layout.lines = lines_type::constrain_batches(rows.unknowns, layout.points, *st, discard, compact);
            system_type root_slots {layout.lines.required_witness_size - 1, {}};
            const auto root = loop_type::extension::reserve(root_slots);
            layout.loop = loop_type::constrain_batches(root_slots.unknowns, layout.lines, root, discard, compact);
            layout.target = target_type::constrain_batches(layout.loop.required_witness_size - 1, *st, layout.loop,
                                                           discard, compact);

            // Charge the shared root to the folded loop once, at the point where its slots are reserved.
            const auto describe = [&](stage part, std::size_t bits, std::size_t batches) {
                auto &s = result.stages_[part];
                s.unknowns = bits;
                s.batches = batches;
                for (std::size_t i = 0; i < batches; ++i) {
                    const auto &op = result.operation(part, i);
                    s.rows += op.reductions.size() + op.groups.size();
                    s.widest_row = std::max(s.widest_row, op.widest_row);
                }
            };
            describe(miller_lines, layout.lines.required_witness_size - layout.points.required_witness_size,
                     1 + layout.lines.steps.size());
            describe(folded_loop, layout.loop.required_witness_size - layout.lines.required_witness_size,
                     layout.loop.operations.size());
            describe(pairing_target, layout.target.required_witness_size - layout.loop.required_witness_size,
                     layout.target.products.size());
            for (const auto &s : result.stages_) {
                result.logical_rows_ += s.rows;
            }
            const auto extra = (row_multiple - result.logical_rows_ % row_multiple) % row_multiple;
            if (extra) {
                result.stages_[padding] = {0, extra, 1, 1};
            }
            rows.unknowns = result.num_variables();
            return result;
        }

        // For an invalid proof the failing stage throws before any partial witness reaches the caller.
        static witness_type lift(const compiled_statement &statement, const proof_type &proof) {
            auto w = fp::make_witness(statement.point_rows_);
            const auto &layout = statement.layout_;
            layout.points.assign(w, proof);
            layout.lines.assign(w);
            layout.target.assign_root(w, layout.lines);
            layout.loop.assign(w, layout.lines);
            layout.target.assign(w);
            return w;
        }

        // Read the canonical proof prefix of a witness. Row satisfaction is checked separately.
        static proof_type decode(const compiled_statement &statement, const witness_type &w) {
            if (w.size() != statement.num_variables() + 1 || !w[0].is_one()) {
                throw std::invalid_argument("invalid Groth16 BQS witness dimensions or constant");
            }
            return statement.layout_.points.decode(w);
        }
    };
}    // namespace nil::crypto3::zk::snark::reductions
