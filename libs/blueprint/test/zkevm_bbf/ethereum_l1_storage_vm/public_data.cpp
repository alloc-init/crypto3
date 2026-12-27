#include <iostream>
#include <iterator>
#include <string>
#include <string_view>
#ifdef _WIN32
#include <cstdio>
#include <fcntl.h>
#include <io.h>
#endif
#include <boost/algorithm/hex.hpp>
#include <boost/property_tree/json_parser.hpp>
#include <nil/crypto3/hash/algorithm/hash.hpp>
#include <nil/crypto3/hash/sha2.hpp>
#include <nil/blueprint/zkevm_bbf/types/ethereum_hash.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/ethereum_paris_precompiles.hpp>

namespace {
    using namespace nil::blueprint::bbf;
    using namespace ethereum_rlp;

    std::string hex(view data) {
        std::string text;
        boost::algorithm::hex_lower(data.begin(), data.end(), std::back_inserter(text));
        return text;
    }

    // The Python proof driver uses byte strings and lists for trie witnesses.
    // Decode their wire representation with the same canonical parser as the verifier.
    void write_rlp_json(view raw, unsigned depth) {
        if (depth > 64)
            throw std::invalid_argument("Excessive RLP nesting in trie witness");
        const auto node = exact(raw);
        if (!node.list) {
            std::cout << '"' << hex(node.payload) << '"';
            return;
        }
        std::cout << '[';
        bool first_child = true;
        for (auto child : split_list(raw)) {
            if (!first_child)
                std::cout << ',';
            write_rlp_json(child, depth + 1);
            first_child = false;
        }
        std::cout << ']';
    }

    void approval_context(view encoded) {
        const auto items = split_list(encoded);
        if (items.size() != 4)
            throw std::invalid_argument("Expected header, block, receipt and code");
        const auto parent = string_value(items[0]);
        const auto body = ethereum_paris_detail::parse_single_transaction_body(string_value(items[1]));
        const auto receipt = string_value(items[2]), code = string_value(items[3]);
        if (body.transaction.empty() || body.transaction.front() != 2 || code.empty() || code.size() > 24576)
            throw std::invalid_argument("Expected a Paris type-2 contract call with runtime bytecode");
        const digest parent_hash = nil::crypto3::hash<ethereum_keccak>(parent.begin(), parent.end());
        const digest block_hash = nil::crypto3::hash<ethereum_keccak>(body.header.begin(), body.header.end());
        const auto tx = validate_ethereum_paris_transfer(parent, body.header, body.transaction, receipt, parent_hash,
                                                         block_hash, 1, ethereum_paris_profile::erc20_approve);
        if (tx.sender == tx.recipient || tx.sender == tx.beneficiary || tx.recipient == tx.beneficiary ||
            from_big_endian(tx.recipient) <= 9)
            throw std::invalid_argument("Expected three distinct accounts and a contract destination");
        boost::property_tree::ptree result;
        result.put("parent_hash", hex(tx.parent_hash));
        result.put("block_hash", hex(tx.block_hash));
        result.put("parent_state_root", hex(tx.parent_state_root));
        result.put("final_state_root", hex(tx.state_root));
        result.put("sender", hex(tx.sender));
        result.put("contract", hex(tx.recipient));
        result.put("beneficiary", hex(tx.beneficiary));
        const digest code_hash = nil::crypto3::hash<ethereum_keccak>(code.begin(), code.end());
        result.put("code_hash", hex(code_hash));
        result.put("block_number", ethereum_paris_detail::parse_header(body.header).number);
        result.put("gas_used", tx.gas_used);
        result.put("gas_limit", tx.gas_limit);
        result.put("nonce", tx.nonce);
        result.put("value", tx.value);
        result.put("base_fee", tx.base_fee);
        result.put("effective_gas_price", tx.effective_gas_price);
        result.put("max_fee_per_gas", tx.max_fee_per_gas);
        result.put("calldata", hex(tx.calldata));
        boost::property_tree::write_json(std::cout, result, false);
    }
}    // namespace

int main(int argc, char **argv) {
    try {
#ifdef _WIN32
        if (_setmode(_fileno(stdin), _O_BINARY) == -1 || _setmode(_fileno(stdout), _O_BINARY) == -1)
            throw std::runtime_error("Unable to configure binary input and output");
#endif
        if (argc != 2)
            throw std::invalid_argument("Expected a Crypto3 public-data operation");
        const std::string_view op = argv[1];
        const bytes input((std::istreambuf_iterator<char>(std::cin)), {});
        if (std::cin.bad())
            throw std::runtime_error("Unable to read public data");
        auto write = [](view data) { std::cout.write(reinterpret_cast<const char *>(data.data()), data.size()); };
        if (op == "keccak") {
            const digest result = nil::crypto3::hash<ethereum_keccak>(input);
            write(result);
        } else if (op == "sha256") {
            using hash = nil::crypto3::hashes::sha2<256>;
            const hash::digest_type result = nil::crypto3::hash<hash>(input);
            write(result);
        } else if (op == "paris-precompile") {
            if (input.empty())
                throw std::invalid_argument("Missing Paris precompile address");
            write(ethereum_paris_detail::paris_precompile(input.front(), view(input).subspan(1), UINT64_MAX).output);
        } else if (op == "rlp-string")
            write(encode_bytes(input));
        else if (op == "rlp-list")
            write(wrap(0xc0, input));
        else if (op == "rlp-decode")
            write_rlp_json(input, 0);
        else if (op == "paris-approval")
            approval_context(input);
        else
            throw std::invalid_argument("Unknown Crypto3 public-data operation");
        if (!std::cout)
            throw std::runtime_error("Unable to write public data");
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
