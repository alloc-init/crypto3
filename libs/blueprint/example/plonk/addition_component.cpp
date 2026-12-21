#include <iostream>

#include <nil/crypto3/algebra/curves/pallas.hpp>
#include <nil/blueprint/components/algebra/fields/plonk/addition.hpp>
#include <nil/blueprint/utils/satisfiability_check.hpp>

int main() {
    using namespace nil::blueprint;
    using field = nil::crypto3::algebra::curves::pallas::base_field_type;
    using system_type = nil::crypto3::zk::snark::plonk_constraint_system<field>;
    using addition = components::plonk_native_addition<field>;
    using var = addition::var;

    circuit<system_type> bp;
    assignment<system_type> table(3, 1, 0, 1);
    table.public_input(0, 0) = 1;
    table.public_input(0, 1) = 3;

    // Assign the operands and sum to witness columns 0, 1 and 2.
    addition add({0, 1, 2}, {}, {});
    addition::input_type inputs {var(0, 0, false, var::column_type::public_input),
                                 var(0, 1, false, var::column_type::public_input)};
    generate_circuit(add, bp, table, inputs, 0);
    auto result = generate_assignments(add, table, inputs, 0);
    auto sum = var_value(table, result.output);
    std::cout << "1 + 3 = " << sum << '\n';
    return sum == field::value_type(4) && satisfiability_checker<field>::is_satisfied(bp, table) ? 0 : 1;
}
