// Regenerate the verifier fixture with the current Placeholder proof and wire formats.
#include "placeholder_parameters.hpp"

#include <array>
#include <bit>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <numeric>
#include <stdexcept>
#include <utility>
#include <vector>

#include <nil/blueprint/components/hashes/poseidon/plonk/poseidon.hpp>
#include <nil/crypto3/zk/snark/arithmetization/plonk/padding.hpp>
#include <nil/crypto3/zk/snark/systems/plonk/placeholder/prover.hpp>
#include <nil/crypto3/zk/snark/systems/plonk/placeholder/verifier.hpp>

namespace {
    using namespace nil::blueprint;
    using namespace nil::blueprint::test::placeholder;

    void write_file(const std::filesystem::path &path, const auto &encoded) {
        std::vector<std::uint8_t> bytes(encoded.length());
        auto cursor = bytes.begin();
        if (encoded.write(cursor, bytes.size()) != nil::marshalling::status_type::success || cursor != bytes.end()) {
            throw std::runtime_error("Cannot encode " + path.string());
        }
        std::ofstream output;
        output.exceptions(std::ios::failbit | std::ios::badbit);
        output.open(path, std::ios::binary);
        output.write(reinterpret_cast<const char *>(bytes.data()), bytes.size());
        output.close();
    }

    field::value_type digest(field::value_type left, field::value_type right) {
        test::pasta_permutation<field>::state_type state {0, left, right};
        test::pasta_permutation<field>::permute(state);
        return state.back();
    }

    void generate(const std::filesystem::path &directory) {
        using poseidon = components::plonk_poseidon<field, field>;
        using var = poseidon::var;
        std::array<std::uint32_t, 15> witnesses;
        std::iota(witnesses.begin(), witnesses.end(), 0);
        const poseidon component(witnesses);
        circuit<constraint_system> bp;
        assignment<constraint_system> table(witnesses.size(), 0, 1, poseidon::gates_amount);

        // Constrain the four leaves and the independently computed root as constants.
        for (std::size_t i = 0; i <= 4; ++i) {
            table.constant(0, i) = i;
        }
        table.constant(0, 5) = digest(digest(1, 2), digest(3, 4));
        auto constant = [](int row) { return var(0, row, false, var::column_type::constant); };
        auto combine = [&](std::size_t row, var left, var right) {
            poseidon::input_type input {{constant(0), left, right}};
            components::generate_circuit(component, bp, table, input, row);
            return components::generate_assignments(component, table, input, row).output_state.back();
        };
        auto left = combine(0, constant(1), constant(2));
        auto right = combine(component.rows_amount, constant(3), constant(4));
        auto root = combine(2 * component.rows_amount, left, right);
        bp.add_copy_constraint({root, constant(5)});

        auto desc = table.get_description();
        desc.usable_rows_amount = table.rows_amount();
        desc.rows_amount = snark::basic_padding(table);
        // Two FRI queries keep this deterministic smoke test small.
        fri_params fri(1, std::bit_width(desc.rows_amount) - 1, 2, 4, false);
        scheme prover_scheme(fri);
        auto pub = snark::placeholder_public_preprocessor<field, params>::process(bp, table.public_table(), desc,
                                                                                  prover_scheme);
        auto priv = snark::placeholder_private_preprocessor<field, params>::process(bp, table.private_table(), desc);
        auto result = snark::placeholder_prover<field, params>::process(pub, std::move(priv), desc, bp, prover_scheme);
        scheme verifier_scheme(fri);
        if (!snark::placeholder_verifier<field, params>::process(*pub.common_data, result, desc, bp, verifier_scheme)) {
            throw std::runtime_error("Native verification failed");
        }

        std::filesystem::create_directories(directory);
        write_file(directory / "circuit.crct", wire::fill_plonk_constraint_system<endian, constraint_system>(bp));
        write_file(directory / "common.dat", wire::fill_placeholder_common_data<endian, common_data>(*pub.common_data));
        write_file(directory / "proof.bin", wire::fill_placeholder_proof<endian, proof>(result, fri));
    }
}    // namespace

int main(int argc, char **argv) {
    if (argc != 2) {
        std::cerr << "Usage: generate_merkle_tree_poseidon <output-directory>\n";
        return 1;
    }
    generate(argv[1]);
}
