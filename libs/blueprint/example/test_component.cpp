#include <iostream>

#include <nil/crypto3/algebra/curves/pallas.hpp>
#include <nil/blueprint/components/algebra/fields/plonk/addition.hpp>
#include <nil/blueprint/components/algebra/fields/plonk/multiplication.hpp>
#include <nil/blueprint/utils/satisfiability_check.hpp>

int main() {
    using namespace nil::blueprint;
    using field = nil::crypto3::algebra::curves::pallas::base_field_type;
    using system_type = nil::crypto3::zk::snark::plonk_constraint_system<field>;
    using addition = components::plonk_native_addition<field>;
    using multiplication = components::multiplication<system_type, field, basic_non_native_policy<field>>;
    using var = addition::var;

    circuit<system_type> bp;
    assignment<system_type> table(3, 1, 0, 2);
    table.public_input(0, 0) = 3;
    table.public_input(0, 1) = 5;
    var x(0, 0, false, var::column_type::public_input);
    var five(0, 1, false, var::column_type::public_input);

    // Compute x^3 + x + 5, passing the output of each row to the next.
    multiplication mul({0, 1, 2}, {}, {});
    addition add({0, 1, 2}, {}, {});
    auto apply = [&](const auto &component, var lhs, var rhs, std::size_t row) {
        generate_circuit(component, bp, table, {lhs, rhs}, row);
        return generate_assignments(component, table, {lhs, rhs}, row).output;
    };
    auto square = apply(mul, x, x, 0);
    auto cube = apply(mul, square, x, 1);
    auto sum = apply(add, cube, x, 2);
    auto result = var_value(table, apply(add, sum, five, 3));
    std::cout << "3^3 + 3 + 5 = " << result << '\n';
    return result == field::value_type(35) && satisfiability_checker<field>::is_satisfied(bp, table) ? 0 : 1;
}
