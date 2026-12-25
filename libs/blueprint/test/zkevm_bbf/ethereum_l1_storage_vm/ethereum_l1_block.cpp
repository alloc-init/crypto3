#include <fstream>
#include <iostream>
#include <charconv>
#include <nil/blueprint/zkevm_bbf/ethereum_l1_transfers_proof.hpp>
#include <nil/blueprint/zkevm_bbf/ethereum_l1_transfers_dfri_wire.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/ethereum_l1_json.hpp>

namespace {
    using namespace nil::blueprint::bbf;
    ethereum_l1_transfers_data read_transfers(std::istream &input) {
        boost::property_tree::ptree json;
        boost::property_tree::read_json(input, json);
        ethereum_l1_transfers_data data;
        data.parent_header = ethereum_hex_bytes(json.get<std::string>("parent_header"));
        data.block = ethereum_hex_bytes(json.get<std::string>("block"));
        auto read_list = [&](const char *key, auto &out) {
            for (const auto &[name, value] : json.get_child(key)) {
                if (!name.empty() || !value.empty())
                    throw std::invalid_argument("Expected an array of hex strings");
                out.push_back(ethereum_hex_bytes(value.get_value<std::string>()));
            }
        };
        read_list("receipts", data.receipts);
        read_list("parent_nodes", data.parent_nodes);
        if (json.get_child_optional("ancestors"))
            read_list("ancestors", data.ancestors);
        if (json.get_child_optional("codes"))
            read_list("codes", data.codes.emplace());
        return data;
    }
}    // namespace

int main(int argc, char **argv) {
    using namespace nil::blueprint::bbf;
    const std::string_view mode = argc > 1 ? argv[1] : "";
    const bool prove = mode.starts_with("prove");
    const bool checking = mode.starts_with("verify");
    const auto family = mode.substr(prove ? 5 : checking ? 6 : 0);
    const bool dfri_192 = family == "-transfers-dfri-192", empty_192 = family == "-transfers-empty-192";
    const bool dfri = dfri_192 || family == "-transfers-dfri";
    const bool batch = dfri || empty_192 || family == "-transfers";
    const bool call = family == "-call-settlement";
    if ((!prove && !checking) || (!batch && !call && !family.empty()) || (batch ? argc != 7 && argc != 9 : argc != 6)) {
        std::cerr
            << "Usage: blueprint_ethereum_l1_block {prove|verify|prove-call-settlement|verify-call-settlement}"
               " BLOCK.json PARENT_HASH BLOCK_HASH PROOF.bin\n"
               "       blueprint_ethereum_l1_block {prove|verify}-transfers[-dfri|-dfri-192|-empty-192]"
               " BLOCK.json PARENT_HASH BLOCK_HASH PROOF.bin MAX_TRANSACTIONS [MAX_MODEXP_BYTES MAX_BLAKE2_ROUNDS]\n";
        return 2;
    }
    try {
        std::ifstream input(argv[2]);
        if (!input)
            throw std::runtime_error("Unable to open the public block data");
        const auto parent = ethereum_block_identity(argv[3]), child = ethereum_block_identity(argv[4]);
        constexpr std::uint64_t ethereum_mainnet_chain_id = 1;
        std::size_t capacity = 0;
        ethereum_paris_detail::precompile_capacity precompiles;
        ethereum_l1_block_data data;
        ethereum_l1_transfers_data transfers;
        if (batch) {
            auto parse_limit = [](std::string_view limit, auto &value) {
                const auto [end, error] = std::from_chars(limit.data(), limit.data() + limit.size(), value);
                if (error != std::errc {} || end != limit.data() + limit.size())
                    throw std::invalid_argument("Expected a nonnegative prover capacity");
            };
            parse_limit(argv[6], capacity);
            if (argc == 9) {
                parse_limit(argv[7], precompiles.modexp_operand_bytes);
                parse_limit(argv[8], precompiles.blake2_rounds);
            }
            transfers = read_transfers(input);
        } else {
            data = read_ethereum_l1_block(input);
        }
        auto verify = [&](const auto &proof) {
            if (batch) {
                const auto check = empty_192 ? verify_ethereum_l1_empty_192 :
                                   dfri_192  ? verify_ethereum_l1_transfers_dfri_192_file :
                                   dfri      ? verify_ethereum_l1_transfers_dfri_file :
                                               verify_ethereum_l1_transfers;
                return check(transfers, parent, child, ethereum_mainnet_chain_id, capacity, proof, precompiles);
            }
            const auto check = call ? verify_ethereum_l1_call_settlement : verify_ethereum_l1_block;
            return check(data, parent, child, ethereum_mainnet_chain_id, proof);
        };
        if (prove) {
            const auto generate = call ? prove_ethereum_l1_call_settlement : prove_ethereum_l1_block;
            const auto generate_batch = empty_192 ? prove_ethereum_l1_empty_192 :
                                        dfri_192  ? prove_ethereum_l1_transfers_dfri_192_file :
                                        dfri      ? prove_ethereum_l1_transfers_dfri_file :
                                                    prove_ethereum_l1_transfers;
            const auto proof =
                batch ? generate_batch(transfers, parent, child, ethereum_mainnet_chain_id, capacity, precompiles) :
                        generate(data, parent, child, ethereum_mainnet_chain_id);
            if (!verify(proof))
                throw std::runtime_error("Generated proof failed verification");
            std::ofstream out(argv[5], std::ios::binary);
            if (!out.write(reinterpret_cast<const char *>(proof.data()), proof.size()) || !out.flush())
                throw std::runtime_error("Unable to write the proof");
            std::cout << "Wrote and verified " << proof.size() << " proof bytes\n";
        } else {
            std::ifstream in(argv[5], std::ios::binary | std::ios::ate);
            if (!in)
                throw std::runtime_error("Unable to open the proof");
            const auto length = in.tellg();
            const auto max_size = dfri_192 ? max_ethereum_transfer_dfri_192_bytes :
                                  dfri     ? max_ethereum_transfer_dfri_bytes :
                                  batch    ? max_ethereum_transfer_batch_proof_bytes :
                                             ethereum_l1_proof_detail::max_proof_bytes;
            if (length <= 0 || length > std::streamoff(max_size))
                throw std::runtime_error("Invalid Ethereum L1 proof length");
            ethereum_rlp::bytes proof(static_cast<std::size_t>(length));
            in.seekg(0);
            if (!in.read(reinterpret_cast<char *>(proof.data()), length))
                throw std::runtime_error("Unable to read the proof");
            if (!verify(proof))
                throw std::runtime_error("Ethereum L1 block verification failed");
            std::cout << (call ? "Verified Ethereum L1 call settlement " : "Verified Ethereum L1 block ") << argv[4]
                      << '\n';
        }
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
