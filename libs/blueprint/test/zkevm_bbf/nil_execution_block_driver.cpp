#include <charconv>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <boost/property_tree/json_parser.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/nil_execution_block_json.hpp>
#include <nil/blueprint/zkevm_bbf/nil_execution_block_proof.hpp>

namespace {
    using namespace nil::blueprint::bbf;
    using bytes = std::vector<std::uint8_t>;

    bytes read_file(const char *path, std::size_t capacity) {
        std::ifstream in(path, std::ios::binary | std::ios::ate);
        const auto size = in.tellg();
        if (size <= 0 || static_cast<std::uintmax_t>(size) > capacity)
            throw std::runtime_error(std::string("Missing, empty or oversized file: ") + path);
        bytes out(static_cast<std::size_t>(size));
        in.seekg(0);
        if (!in.read(reinterpret_cast<char *>(out.data()), size))
            throw std::runtime_error("Incomplete input file");
        return out;
    }

    void write_file(const char *path, std::span<const std::uint8_t> data) {
        std::ofstream out(path, std::ios::binary);
        if (!out.write(reinterpret_cast<const char *>(data.data()), data.size()) || !out.flush())
            throw std::runtime_error(std::string("Cannot write ") + path);
    }

    nil_execution_json::tree json_file(const char *path) {
        auto bytes = read_file(path, 2 * 1024 * 1024);
        std::istringstream in(std::string(bytes.begin(), bytes.end()));
        nil_execution_json::tree tree;
        boost::property_tree::read_json(in, tree);
        return tree;
    }
}    // namespace

int main(int argc, char **argv) {
    try {
        using namespace nil::blueprint::bbf;
        const std::string_view cmd = argc > 1 ? argv[1] : "";
        const bool candidate = cmd == "prove-192" || cmd == "verify-192";
        const bool verify = cmd == "verify" || cmd == "verify-192", profile = cmd == "profile";
        const bool prove = cmd == "prove" || cmd == "prove-192";
        if (!((verify && argc == 9) || (profile && argc == 9) || (prove && argc == 10))) {
            std::cerr << "usage:\n  blueprint_nil_execution_block profile WITNESS PROPOSAL SHARD PARENT CHILD "
                         "GAS_SCALE LAYOUT\n"
                         "  blueprint_nil_execution_block {prove|prove-192} WITNESS PROPOSAL SHARD PARENT CHILD "
                         "GAS_SCALE LAYOUT PROOF\n"
                         "  blueprint_nil_execution_block {verify|verify-192} PROPOSAL SHARD PARENT CHILD GAS_SCALE "
                         "LAYOUT PROOF\n";
            return 2;
        }
        int i = 2;
        const char *witness_file = verify ? nullptr : argv[i++];
        const auto proposal = nil_execution_json::proposal(json_file(argv[i++]));
        nil_execution_proof::check_proposal(proposal);
        const auto shard = static_cast<std::uint32_t>(nil_execution_proof::unsigned_number(argv[i++], UINT16_MAX));
        const auto parent = nil_execution_json::digest(argv[i++]), child = nil_execution_json::digest(argv[i++]);
        const std::string scale_text = argv[i++];
        std::size_t end;
        const double scale = std::stod(scale_text, &end);
        if (end != scale_text.size())
            throw std::invalid_argument("Invalid gas scale");
        zkevm_big_field::nil_execution_header_shape {shard, 0, scale}.gas_increase();
        const char *layout_file = argv[i++];
        if (profile) {
            const auto witness = nil_execution_json::witness(json_file(witness_file));
            const auto prepared = prepare_nil_execution_block(witness, proposal, parent, child, shard, scale);
            const auto description = nil_execution_proof::encode_layout(prepared.first);
            write_file(layout_file, {reinterpret_cast<const std::uint8_t *>(description.data()), description.size()});
            return 0;
        }
        const auto description = read_file(layout_file, 64 * 1024);
        std::istringstream in(std::string(description.begin(), description.end()));
        const auto shape = nil_execution_proof::read_layout(in, proposal, shard, scale);
        const char *proof_file = argv[i];
        if (verify) {
            const auto proof = read_file(proof_file, candidate ? nil_execution_proof::max_proof_192_bytes :
                                                                 nil_execution_proof::max_proof_bytes);
            const auto check = candidate ? verify_nil_execution_block_192 : verify_nil_execution_block;
            if (!check(proposal, parent, child, shape, proof)) {
                std::cerr << "Nil block proof rejected\n";
                return 1;
            }
            std::cout << "Nil block proof verified\n";
        } else {
            const auto witness = nil_execution_json::witness(json_file(witness_file));
            const auto generate = candidate ? prove_nil_execution_block_192 : prove_nil_execution_block;
            const auto proof = generate(witness, proposal, parent, child, shape);
            write_file(proof_file, proof);
            std::cout << "Nil block proof written (" << proof.size() << " bytes)\n";
        }
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
