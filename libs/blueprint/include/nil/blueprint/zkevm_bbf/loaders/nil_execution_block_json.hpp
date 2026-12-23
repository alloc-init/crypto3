#pragma once

#include <sstream>
#include <string_view>
#include <boost/algorithm/hex.hpp>
#include <boost/property_tree/ptree.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/nil_execution_block.hpp>

namespace nil::blueprint::bbf::nil_execution_json {
    using tree = boost::property_tree::ptree;
    using bytes = std::vector<std::uint8_t>;

    inline bytes hex(std::string_view text) {
        if (text.starts_with("0x"))
            text.remove_prefix(2);
        if (text.size() % 2)
            throw std::invalid_argument("Nil hex must contain whole bytes");
        bytes result;
        boost::algorithm::unhex(text.begin(), text.end(), std::back_inserter(result));
        return result;
    }

    inline std::array<std::uint8_t, 32> digest(const std::string &text) {
        const auto value = hex(text);
        std::array<std::uint8_t, 32> out;
        if (value.size() != out.size())
            throw std::invalid_argument("Nil block digest must be 32 bytes");
        std::copy(value.begin(), value.end(), out.begin());
        return out;
    }

    inline std::vector<bytes> records(const tree &list) {
        std::vector<bytes> out;
        for (const auto &[key, node] : list) {
            if (!key.empty() || !node.empty())
                throw std::invalid_argument("Expected a list of SSZ or trie-node hex strings");
            out.push_back(hex(node.data()));
        }
        if (!list.data().empty())
            throw std::invalid_argument("Expected Nil record list");
        return out;
    }

    inline nil_execution_proposal proposal(const tree &t) {
        nil_execution_proposal out {};
        out.parent_height = t.get<std::uint64_t>("proposal_parent_height");
        out.parent_hash = digest(t.get<std::string>("proposal_parent_hash"));
        out.main_chain_hash = digest(t.get<std::string>("proposal_main_chain_hash"));
        for (const auto &node : t.get_child("shard_hashes"))
            out.shard_hashes.push_back(digest(node.second.data()));
        out.inbound = records(t.get_child("proposal_inbound"));
        if (const auto list = t.get_child_optional("forwarded"))
            out.forwarded = records(*list);
        return out;
    }

    inline nil_execution_block_data witness(const tree &t) {
        if (t.get<std::string>("revision") != "d67cbbe8e86d8703f29f2bdb26e106912ae78c01")
            throw std::invalid_argument("Unsupported Nil node revision");
        nil_execution_block_data out {};
        out.parent_header = hex(t.get<std::string>("parent_header"));
        out.header = hex(t.get<std::string>("header"));
        out.inbound = records(t.get_child("inbound"));
        out.outbound = records(t.get_child("outbound"));
        out.receipts = records(t.get_child("receipts"));
        if (const auto p = t.get_child_optional("refund_account_proof"))
            out.refund_account_proofs.push_back(records(*p));
        if (const auto paths = t.get_child_optional("refund_account_proofs"))
            for (const auto &p : *paths)
                out.refund_account_proofs.push_back(records(p.second));
        if (const auto created = t.get_child_optional("created_refunds"))
            for (const auto &index : *created)
                if (!out.created_refunds.insert(index.second.get_value<std::size_t>()).second)
                    throw std::invalid_argument("Duplicate Nil refund creation index");
        if (const auto surviving = t.get_child_optional("surviving_account_proofs")) {
            for (const auto &[key, p] : *surviving) {
                std::size_t index {};
                std::istringstream s(key);
                if (!(s >> index) || !s.eof() || !out.surviving_account_proofs.emplace(index, records(p)).second)
                    throw std::invalid_argument("Invalid surviving Nil account index");
            }
        }
        return out;
    }
}    // namespace nil::blueprint::bbf::nil_execution_json
