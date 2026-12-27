#pragma once

#include <bit>
#include <memory>
#include <queue>
#include <stdexcept>
#include <utility>

#include "placeholder_parameters.hpp"
#include <nil/crypto3/zk/snark/arithmetization/plonk/padding.hpp>
#include <nil/crypto3/zk/snark/systems/plonk/placeholder/prover.hpp>
#include <nil/crypto3/zk/snark/systems/plonk/placeholder/verifier.hpp>

namespace nil::blueprint::test::placeholder {
    struct identity_example {
        constraint_system cs;
        std::shared_ptr<common_data> data;
        proof p;
        params::public_input_type public_inputs;
        field::value_type xi;
    };

    inline identity_example prove_example(const constraint_system &cs, params::assignment_table_type &table,
                                          std::size_t max_quotient_chunks = 0) {
        auto public_inputs = table.public_inputs();
        auto desc = table.get_description();
        desc.rows_amount = snark::basic_padding(table);
        fri_params fri(1, std::bit_width(desc.rows_amount) - 1, 2, 4, false);
        scheme prover_scheme(fri);
        auto pub = snark::placeholder_public_preprocessor<field, params>::process(cs, table.public_table(), desc,
                                                                                  prover_scheme, max_quotient_chunks);
        auto priv = snark::placeholder_private_preprocessor<field, params>::process(cs, table.private_table(), desc);
        auto p = snark::placeholder_prover<field, params>::process(pub, std::move(priv), desc, cs, prover_scheme);

        using verifier = snark::placeholder_verifier<field, params>;
        scheme verifier_scheme(fri);
        if (!verifier::process(*pub.common_data, p, desc, cs, verifier_scheme, public_inputs)) {
            throw std::runtime_error("Native Placeholder identity example failed verification");
        }
        scheme challenge_scheme(fri);
        scheme::transcript_type transcript;
        std::queue<field::value_type> challenges;
        field::value_type xi;
        verifier::fill_challenge_queue(*pub.common_data, p, cs, challenge_scheme, transcript, challenges, xi);
        return {cs, pub.common_data, std::move(p), std::move(public_inputs), xi};
    }

    inline identity_example make_split_permutation_example() {
        using var = constraint_system::variable_type;
        params::assignment_table_type table(3, 1, 0, 2);
        table.public_input(0, 0) = 7;
        table.public_input(0, 2) = 1;
        table.witness(2, 0) = 3;
        for (int row = 0; row <= 4; ++row) {
            table.witness(0, row) = row + 2;
        }
        constraint_system::copy_constraints_container_type copies {{var(0, 1, false), var(2, 0, false)}};
        for (int row = 1; row <= 4; ++row) {
            const bool add = row <= 2;
            table.enable_selector(add ? 0 : 1, row);
            copies.emplace_back(var(1, row, false),
                                add ? var(2, row - 1, false) : var(0, 0, false, var::column_type::public_input));
            auto x = table.witness(0, row);
            auto y = table.witness(1, row) = add ? table.witness(2, row - 1) : table.public_input(0, 0);
            table.witness(2, row) = add ? x + y + table.witness(0, row + 1) : x * y + table.witness(0, row - 1);
        }
        const var x(0, 0, true), y(1, 0, true), z(2, 0, true);
        constraint_system cs({{0, x + y + var(0, 1, true) - z}, {1, x * y + var(0, -1, true) - z}}, copies, {}, {},
                             {3});
        // Four permuted columns and two columns per partition.
        return prove_example(cs, table, 3);
    }

    inline identity_example make_lookup_example(bool standalone = false) {
        using var = constraint_system::variable_type;
        params::assignment_table_type table(3, 0, 3, 2);
        // All four binary products in the table. The (1,1,1) tuple occurs twice in the witness.
        for (int row = 0; row <= 4; ++row) {
            int bits = row == 0 ? 3 : row - 1;
            table.witness(0, row) = bits >> 1;
            table.witness(1, row) = bits & 1;
            table.witness(2, row) = table.witness(0, row) * table.witness(1, row);
            table.enable_selector(0, row);
            if (row > 0) {
                table.enable_selector(1, row);
                for (int i = 0; i < 3; ++i) {
                    table.constant(i, row) = table.witness(i, row);
                }
            }
        }
        const var x(0, 0, true), y(1, 0, true), z(2, 0, true);
        snark::plonk_lookup_constraint<field> lookup {1, {x, y, z}};
        constraint_system::lookup_table_type products(3, 1);
        products.append_option({var(0, 0, true, var::column_type::constant),
                                var(1, 0, true, var::column_type::constant),
                                var(2, 0, true, var::column_type::constant)});
        if (standalone) {
            snark::plonk_lookup_constraint<field> swapped {2, {y, x, z}};
            return prove_example(constraint_system({}, {}, {{0, lookup}, {0, swapped}}, {products, products}), table);
        }
        constraint_system cs({{0, x * y - z}}, {{var(0, 0, false), var(2, 0, false)}}, {{0, lookup}}, {products});
        return prove_example(cs, table);
    }

    inline identity_example make_single_column_example() {
        using var = constraint_system::variable_type;
        params::assignment_table_type table(2, 0, 0, 0);
        for (int row = 0; row < 5; ++row) {
            table.witness(0, row) = row % 2;
            table.witness(1, row) = row % 2;
        }
        const var x(0, 0, true), y(1, 0, true);
        constraint_system cs({{snark::PLONK_SPECIAL_SELECTOR_ALL_ROWS_SELECTED, {x * x - x, x - y}}},
                             {{var(0, 0, false), var(0, 2, false)}});
        return prove_example(cs, table);
    }

    inline identity_example make_gate_example() {
        using var = constraint_system::variable_type;
        params::assignment_table_type table(3, 0, 0, 1);
        for (int row = 0; row < 5; ++row) {
            table.witness(0, row) = row + 1;
            table.witness(1, row) = row + 2;
            table.witness(2, row) = (row + 1) * (row + 2);
            table.enable_selector(0, row);
        }
        const var x(0, 0, true), y(1, 0, true), z(2, 0, true);
        return prove_example(constraint_system({{0, x * y - z}}, {}), table);
    }
}    // namespace nil::blueprint::test::placeholder
