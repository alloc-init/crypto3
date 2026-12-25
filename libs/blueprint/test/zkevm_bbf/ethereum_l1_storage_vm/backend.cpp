#include <fstream>
#include <iostream>

#include <nil/blueprint/zkevm_bbf/ethereum_l1_proof.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/circuits/ethereum_l1_execution_path.hpp>

// Internal circuit backend. The block verifier regenerates this description
// itself. A caller-supplied gate file by itself is not a block statement.
int main(int argc, char **argv) {
    using namespace nil::blueprint::bbf;
    using namespace ethereum_l1_proof_detail;
    using namespace zkevm_big_field;
    using component = ethereum_l1_execution_path<field, GenerationStage::assignment>;
    using path_builder = circuit_builder<field, ethereum_l1_execution_path, ethereum_path_shape>;
    try {
        if (argc != 4)
            throw std::runtime_error("Usage: backend {prove|verify} CIRCUIT PROOF");
        std::ifstream input(argv[2]);
        ethereum_path_shape shape;
        std::size_t count {};
        if (!(input >> shape.inputs >> count) || shape.inputs > 65536 || count > 131072)
            throw std::runtime_error("Invalid circuit dimensions");
        component::input_type public_data;
        for (std::size_t i = 0; i < shape.inputs; ++i) {
            std::string hex;
            if (!(input >> hex) || hex.empty() || hex.size() > 62 ||
                hex.find_first_not_of("0123456789abcdef") != hex.npos)
                throw std::runtime_error("Invalid public field element");
            field::value_type v {};
            for (char c : hex)
                v = v * 16 + (c <= '9' ? c - '0' : c - 'a' + 10);
            public_data.values.push_back(v);
        }
        for (std::size_t i = 0; i < count; ++i) {
            ethereum_path_gate g {};
            if (!(input >> g.operation >> g.lhs >> g.rhs))
                throw std::runtime_error("Truncated circuit");
            shape.gates.push_back(g);
        }
        std::string extra;
        if (input >> extra)
            throw std::runtime_error("Trailing data after circuit");
        if (std::string_view(argv[1]) == "prove") {
            auto proof = prove_circuit<path_builder>(public_data, shape);
            std::ofstream out(argv[3], std::ios::binary);
            if (!out.write(reinterpret_cast<const char *>(proof.data()), proof.size()) || !out.flush())
                throw std::runtime_error("Could not write execution proof");
        } else if (std::string_view(argv[1]) == "verify") {
            std::ifstream file(argv[3], std::ios::binary | std::ios::ate);
            auto n = file.tellg();
            if (n <= 0 || n > std::streamoff(4 * 1024 * 1024))
                throw std::runtime_error("Invalid proof length");
            file.seekg(0);
            ethereum_rlp::bytes proof(static_cast<std::size_t>(n));
            if (!file.read(reinterpret_cast<char *>(proof.data()), n) ||
                !verify_circuit<path_builder, 4 * 1024 * 1024>([&] { return public_data; }, proof, shape))
                throw std::runtime_error("Execution proof rejected");
        } else
            throw std::runtime_error("Unknown execution command");
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
