#pragma once

#include <istream>
#include <string_view>
#include <boost/algorithm/hex.hpp>
#include <boost/property_tree/json_parser.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/ethereum_l1_block.hpp>

namespace nil::blueprint::bbf {
    inline ethereum_rlp::bytes ethereum_hex_bytes(std::string_view hex) {
        if (hex.starts_with("0x"))
            hex.remove_prefix(2);
        if (hex.size() % 2)
            throw std::invalid_argument("Expected whole hex bytes");
        ethereum_rlp::bytes bytes;
        boost::algorithm::unhex(hex.begin(), hex.end(), std::back_inserter(bytes));
        return bytes;
    }

    inline ethereum_rlp::digest ethereum_block_identity(std::string_view hex) {
        const auto bytes = ethereum_hex_bytes(hex);
        ethereum_rlp::digest id;
        if (bytes.size() != id.size())
            throw std::invalid_argument("Expected a 32-byte block hash");
        std::copy(bytes.begin(), bytes.end(), id.begin());
        return id;
    }

    inline ethereum_l1_block_data read_ethereum_l1_block(std::istream &input) {
        boost::property_tree::ptree json;
        boost::property_tree::read_json(input, json);
        auto bytes = [&](const char *key) { return ethereum_hex_bytes(json.get<std::string>(key)); };
        ethereum_l1_block_data data {bytes("parent_header"), bytes("block"), bytes("receipt"), {}, {}};
        if (auto code = json.get_optional<std::string>("code"))
            data.code = ethereum_hex_bytes(*code);
        std::array<std::string, 3> roles {"sender", "recipient", "beneficiary"};
        for (std::size_t i = 0; i < roles.size(); ++i) {
            const auto &account = json.get_child("accounts." + roles[i]);
            auto proof = [&](const char *key, auto &out) {
                for (const auto &row : account.get_child(key))
                    out.push_back(ethereum_hex_bytes(row.second.get_value<std::string>()));
            };
            proof("before.proof", data.before[i]);
            proof("after.proof", data.after[i]);
        }
        return data;
    }
}    // namespace nil::blueprint::bbf
