#pragma once

#include <filesystem>
#include <sstream>
#include <boost/property_tree/json_parser.hpp>
#include <nil/blueprint/zkevm_bbf/input_generators/hardhat_input_generator.hpp>

namespace mcopy_fixture {
    using boost::property_tree::ptree;
    inline ptree oracle_cases() {
        ptree cases;
        read_json((std::filesystem::path(TEST_DATA_DIR) / "mcopy" / "nil.json").string(), cases);
        return cases;
    }

    inline ptree capture(const ptree &example) {
        ptree block, account, accounts, transaction, capture;
        block.put("block.number", 1);
        block.put("block.parentHash", "0x0");
        block.put("block.baseFeePerGas", "0x0");
        block.put("block.difficulty", 0);
        block.put("block.timestamp", 1);
        block.add_child("eth_accounts", ptree {});
        account.put("address", "0x100");
        account.put("balance", "0x0");
        account.put("nonce", "0x0");
        account.put("bytecode", "0x" + example.get<std::string>("bytecode"));
        account.add_child("storage", ptree {});
        accounts.add_child("0x100", account);
        block.add_child("accounts", accounts);
        transaction.put("tx.to", "0x100");
        transaction.put("tx.from", "0x200");
        transaction.put("tx.gasPrice.hex", "0x0");
        std::ostringstream gas;
        gas << "0x" << std::hex << (21000 + example.get<unsigned>("entry_gas"));
        transaction.put("tx.gasLimit.hex", gas.str());
        transaction.put("tx.value.hex", "0x0");
        transaction.put("tx.hash", "0x123");
        transaction.put("tx.data", "0x");
        transaction.add_child("trace.structLogs", example.get_child("structLogs"));
        block.add_child("transactions.0x123", transaction);
        capture.add_child("0x456", block);
        return capture;
    }
}    // namespace mcopy_fixture
