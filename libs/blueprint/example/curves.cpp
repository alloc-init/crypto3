#include <iostream>

#include <nil/crypto3/algebra/curves/pallas.hpp>
#include <nil/blueprint/components/algebra/curves/pasta/plonk/unified_addition.hpp>
#include <nil/blueprint/utils/satisfiability_check.hpp>

int main() {
    using namespace nil::blueprint;
    using curve = nil::crypto3::algebra::curves::pallas;
    using field = curve::base_field_type;
    using system_type = nil::crypto3::zk::snark::plonk_constraint_system<field>;
    using addition = components::unified_addition<system_type, curve>;
    using var = addition::var;

    // Add two Pallas points and compare with native curve arithmetic.
    const auto p = curve::g1_type<>::value_type::one().to_affine();
    const auto q = p + p;
    const auto expected = p + q;
    circuit<system_type> bp;
    assignment<system_type> table(11, 1, 0, 1);
    table.public_input(0, 0) = p.X;
    table.public_input(0, 1) = p.Y;
    table.public_input(0, 2) = q.X;
    table.public_input(0, 3) = q.Y;

    addition add({0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10}, {}, {});
    auto input = [](int row) { return var(0, row, false, var::column_type::public_input); };
    addition::input_type inputs {{input(0), input(1)}, {input(2), input(3)}};
    generate_circuit(add, bp, table, inputs, 0);
    auto result = generate_assignments(add, table, inputs, 0);
    auto x = var_value(table, result.X);
    auto y = var_value(table, result.Y);
    std::cout << "P + Q = (" << x << ", " << y << ")\n";
    return x == expected.X && y == expected.Y && satisfiability_checker<field>::is_satisfied(bp, table) ? 0 : 1;
}
