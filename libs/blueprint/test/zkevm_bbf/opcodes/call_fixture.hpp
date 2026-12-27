#pragma once

#include <boost/property_tree/ptree.hpp>
#include <nil/blueprint/zkevm_bbf/types/static_call_result.hpp>
#include "../circuit_test_fixture.hpp"

namespace opcode_fixtures {
    inline nil::blueprint::bbf::static_call_result call_result(const boost::property_tree::ptree &v,
                                                               const std::vector<std::uint8_t> &address,
                                                               const std::vector<std::uint8_t> &bytes,
                                                               std::size_t budget) {
        using namespace nil::blueprint::bbf;
        const auto digest = hex_string_to_bytes("0x" + v.get<std::string>("keccak"));
        static_call_result result;
        std::copy(address.begin(), address.end(), result.parent_address.begin());
        result.parent_code.length = bytes.size();
        std::copy(digest.begin(), digest.end(), result.parent_code.keccak.begin());
        result.pc = v.get<std::size_t>("pc");
        result.gas_before = v.get<std::size_t>("gas_before");
        result.forwarded = v.get<std::size_t>("forwarded");
        result.resumed_gas = v.get<std::size_t>("resumed_gas");
        result.success = v.get<bool>("success");
        result.return_size = v.get<std::size_t>("return_size");
        result.entry_gas = budget - 21000;
        result.arguments = hex_string_to_bytes("0x" + v.get<std::string>("arguments"));
        result.copied = hex_string_to_bytes("0x" + v.get<std::string>("copied"));
        return result;
    }
}    // namespace opcode_fixtures
