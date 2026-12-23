//---------------------------------------------------------------------------//
// Copyright (c) 2025 Elena Tatuzova   <e.tatuzova@nil.foundation>
//
// MIT License
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.
//---------------------------------------------------------------------------//

#pragma once
#include <nil/crypto3/hash/type_traits.hpp>
#include <nil/crypto3/hash/algorithm/hash.hpp>
#include <algorithm>
#include <boost/property_tree/ptree.hpp>

#include <nil/blueprint/components/hashes/keccak/util.hpp>    //Move needed utils to bbf
#include <nil/blueprint/bbf/generic.hpp>

#include <nil/blueprint/zkevm_bbf/types/hashed_buffers.hpp>
#include <nil/blueprint/zkevm_bbf/types/short_rw_operation.hpp>
#include <nil/blueprint/zkevm_bbf/types/copy_event.hpp>
#include <nil/blueprint/zkevm_bbf/types/zkevm_state.hpp>
#include <nil/blueprint/zkevm_bbf/types/zkevm_account.hpp>
#include <nil/blueprint/zkevm_bbf/types/call_context.hpp>
#include <nil/blueprint/zkevm_bbf/types/block_loader.hpp>

#include <nil/blueprint/zkevm_bbf/util/ptree.hpp>
#include <nil/blueprint/zkevm_bbf/util.hpp>

// #include <nil/blueprint/zkevm_bbf/opcodes/zkevm_opcodes.hpp>
#include <nil/blueprint/zkevm_bbf/input_generators/basic_evm.hpp>

namespace nil {
    namespace blueprint {
        namespace bbf {
            class vmtrace_block_loader : abstract_block_loader {
            protected:
                zkevm_block block;

                std::string path;
                boost::property_tree::ptree block_ptree;
                std::vector<boost::property_tree::ptree> tx_list;
                std::map<zkevm_word_type, zkevm_account> _accounts_initial_state;
                std::set<zkevm_word_type> _existing_accounts;
                std::map<std::pair<std::size_t, std::vector<std::uint8_t>>,
                         std::pair<std::size_t, std::vector<std::uint8_t>>>
                    precompiles_cache;
                boost::property_tree::ptree tx_trace_tree;
                std::size_t current_tx;
                std::map<std::size_t, zkevm_word_type> old_blocks_hashes;
                bool _are_there_more_blocks = true;

            public:
                const boost::property_tree::ptree &get_tx_list(std::size_t tx_order) const {
                    BOOST_ASSERT(tx_list.size() > tx_order);
                    return tx_list.at(tx_order);
                }

                const boost::property_tree::ptree &get_tx_trace_tree(std::size_t tx_order) {
                    if (tx_order != current_tx)
                        load_transaction(tx_order);
                    return tx_trace_tree;
                }

                virtual zkevm_block load_block() override {
                    BOOST_LOG_TRIVIAL(info) << "VmTrace:: Load block " << std::hex << block.hash << std::dec
                                            << " tx_amount = " << block.tx_amount;
                    _are_there_more_blocks = false;
                    return block;
                }

                virtual bool are_there_more_blocks() override {
                    return _are_there_more_blocks;
                }

                virtual std::tuple<zkevm_transaction, std::map<zkevm_word_type, zkevm_account>,
                                   std::set<zkevm_word_type>>
                    load_transaction(std::size_t tx_order) override {
                    current_tx = tx_order;
                    zkevm_transaction tx;

                    auto current_tx_ptree = tx_list[tx_order];
                    std::string tx_hash_string = current_tx_ptree.get_child("tx_hash").data();
                    BOOST_LOG_TRIVIAL(info) << tx_order << ".VmTrace:: load transaction " << tx_hash_string;
                    tx_trace_tree = load_json_input(path + std::string("tx_" + tx_hash_string + ".json"));

                    load_accounts(current_tx_ptree.get_child("execution_trace.prestate_trace"));
                    if (current_tx_ptree.get_child_optional("execution_trace.call_trace"))
                        load_call_trace(current_tx_ptree.get_child("execution_trace.call_trace"));
                    if (tx_trace_tree.get_child_optional("stateDiff"))
                        load_state_diff(tx_trace_tree.get_child("stateDiff"));
                    tx = load_zkevm_transaction(tx_hash_string, current_tx_ptree.get_child("details"));
                    if (tx.to == 0)
                        BOOST_LOG_TRIVIAL(trace) << "DEPLOY TRANSACTION" << std::endl;

                    return {tx, _accounts_initial_state, _existing_accounts};
                }

                virtual std::tuple<zkevm_word_type, std::size_t, std::vector<std::uint8_t>>
                    compute_precompile(zkevm_word_type address, std::vector<std::uint8_t> calldata) override {
                    // Status, gas, returndata
                    auto [g, rdata] = precompiles_cache[{std::size_t(address), calldata}];
                    BOOST_LOG_TRIVIAL(trace)
                        << "Precompile " << std::hex << address << std::dec
                        << " calldata = " << byte_vector_to_sparse_hex_string(calldata) << std::endl
                        << " gas = " << g << std::endl
                        << " returndata = " << byte_vector_to_sparse_hex_string(rdata);
                    return {1, g, rdata};
                }

                vmtrace_block_loader(std::string _path) : path(_path) {
                    block_ptree = load_json_input(path + std::string("block.json"));

                    block.hash = zkevm_word_from_string(block_ptree.get_child("block.hash").data());
                    block.timestamp = zkevm_word_from_string(block_ptree.get_child("block.timestamp").data());
                    block.number = std::size_t(zkevm_word_from_string(block_ptree.get_child("block.number").data()));
                    block.difficulty = zkevm_word_from_string(block_ptree.get_child("block.mixHash").data());
                    // TODO: Find out why
                    block.parent_hash = zkevm_word_from_string(block_ptree.get_child("block.parentHash").data());
                    block.basefee = zkevm_word_from_string(block_ptree.get_child("block.baseFeePerGas").data());
                    block.coinbase = zkevm_word_from_string(block_ptree.get_child("block.miner").data());
                    block.tx_amount = block_ptree.get_child("block.transactions").size();
                    BOOST_LOG_TRIVIAL(trace) << "Transactions amount = " << block.tx_amount;

                    BOOST_LOG_TRIVIAL(trace) << "Old blocks hashes";
                    if (block_ptree.get_child_optional("old_blocks_hashes")) {
                        std::cout << "Old block hashes are presented" << std::endl;
                        for (auto &tr : block_ptree.get_child("old_blocks_hashes")) {
                            std::size_t n = std::size_t(zkevm_word_from_string(tr.second.get_child("number").data()));
                            zkevm_word_type h = zkevm_word_from_string(tr.second.get_child("hash").data());
                            BOOST_LOG_TRIVIAL(trace) << "\t" << n << " : " << std::hex << h << std::dec;
                            block.old_blocks_hashes[n] = h;
                        }
                    }

                    tx_list.clear();
                    for (auto &[k, v] : block_ptree.get_child("transactions")) {
                        tx_list.push_back(v);
                    }
                    BOOST_ASSERT(tx_list.size() == block.tx_amount);
                }

            protected:
                boost::property_tree::ptree load_json_input(std::string path) {
                    std::ifstream ss;
                    // BOOST_LOG_TRIVIAL(trace) << "Open file " << std::string(TEST_DATA_DIR) + path ;
                    ss.open(std::string(TEST_DATA_DIR) + path);
                    if (!ss.is_open()) {
                        BOOST_LOG_TRIVIAL(trace) << "Cannot open file " << std::string(TEST_DATA_DIR) + path;
                        exit(1);
                    }
                    boost::property_tree::ptree pt;
                    boost::property_tree::read_json(ss, pt);
                    ss.close();

                    return pt;
                }

                void load_accounts(const boost::property_tree::ptree &prestate) {
                    BOOST_LOG_TRIVIAL(trace) << "Load accounts";
                    _existing_accounts.clear();
                    _accounts_initial_state.clear();

                    for (std::size_t i = 1; i < 11; i++) {
                        _existing_accounts.insert(i);
                    }
                    for (auto &[account_address, account] : prestate) {
                        zkevm_account acc;
                        acc.address = zkevm_word_from_string(account_address.data());
                        if (account.get_child_optional("nonce")) {
                            acc.seq_no = acc.ext_seq_no =
                                std::size_t(zkevm_word_from_string(account.get_child("nonce").data()));
                        } else {
                            acc.seq_no = acc.ext_seq_no = 0;
                        }
                        if (account.get_child_optional("balance")) {
                            acc.balance = zkevm_word_from_string(account.get_child("balance").data());
                        } else {
                            acc.balance = 0;
                        }
                        if (account.get_child_optional("storage")) {
                            acc.storage = key_value_storage_from_ptree(account.get_child("storage"));
                        }
                        if (account.get_child_optional("code"))
                            acc.bytecode = byte_vector_from_hex_string(account.get_child("code").data(), 2);
                        if (acc.seq_no != 0 || acc.bytecode.size() != 0)
                            _existing_accounts.insert(acc.address);
                        acc.code_hash = zkevm_keccak_hash(acc.bytecode);
                        _accounts_initial_state[acc.address] = acc;
                        BOOST_LOG_TRIVIAL(trace) << "\t" << account_address.data() << " balance = " << std::hex
                                                 << acc.balance << std::dec << " nonce = " << std::dec << acc.seq_no;
                    }
                }

                zkevm_transaction load_zkevm_transaction(std::string _tx_hash, const boost::property_tree::ptree &tt) {
                    zkevm_transaction tx;
                    tx.to = zkevm_word_from_string(tt.get_child("to").data());
                    tx.from = zkevm_word_from_string(tt.get_child("from").data());
                    tx.gasprice = zkevm_word_from_string(tt.get_child("gasPrice").data());
                    tx.max_fee_per_gas = tt.get_child_optional("maxFeePerGas") ?
                                             zkevm_word_from_string(tt.get_child("maxFeePerGas").data()) :
                                             tx.gasprice;
                    tx.max_fee_per_blob_gas = tt.get_child_optional("maxFeePerBlobGas") ?
                                                  zkevm_word_from_string(tt.get_child("maxFeePerBlobGas").data()) :
                                                  0;
                    tx.max_priority_fee_per_gas =
                        tt.get_child_optional("maxPriorityFeePerGas") ?
                            zkevm_word_from_string(tt.get_child("maxPriorityFeePerGas").data()) :
                            0;

                    if (tt.get_child_optional("chainId"))
                        tx.chain_id = std::size_t(zkevm_word_from_string(tt.get_child("chainId").data().c_str()));

                    tx.blob_versioned_hashes.clear();
                    if (tt.get_child_optional("blobVersionedHashes")) {
                        BOOST_LOG_TRIVIAL(trace)
                            << "Blob versioned hashes amount " << tt.get_child("blobVersionedHashes").size();
                        tx.blob_versioned_hashes = zkevm_word_vector_from_ptree(tt.get_child("blobVersionedHashes"));
                    }
                    tx.value = zkevm_word_from_string(tt.get_child("value").data());
                    tx.hash = zkevm_word_from_string(_tx_hash);
                    tx.gas = std::size_t(zkevm_word_from_string(tt.get_child("gas").data()));

                    tx.calldata.clear();
                    tx.calldata = byte_vector_from_hex_string(tt.get_child("input").data(), 2);

                    BOOST_LOG_TRIVIAL(trace) << "CALLDATA size = " << tx.calldata.size() << " : ";
                    BOOST_LOG_TRIVIAL(trace) << byte_vector_to_sparse_hex_string(tx.calldata);
                    tx.account_access_list.clear();
                    tx.storage_access_list.clear();
                    if (tt.get_child_optional("accessList")) {
                        BOOST_LOG_TRIVIAL(trace) << "Access list";
                        for (auto &access_list : tt.get_child("accessList")) {
                            zkevm_word_type address =
                                zkevm_word_from_string(access_list.second.get_child("address").data());
                            BOOST_LOG_TRIVIAL(trace) << std::hex << "\t" << address;
                            tx.account_access_list.insert(address);
                            for (auto &storage : access_list.second.get_child("storageKeys")) {
                                tx.storage_access_list.insert({address, zkevm_word_from_string(storage.second.data())});
                            }
                        }
                    }

                    return tx;
                }

                void load_call_trace(const boost::property_tree::ptree &call_trace) {
                    if (!call_trace.get_child_optional("to")) {
                        BOOST_LOG_TRIVIAL(trace) << "To child is not defined";
                    } else {
                        zkevm_word_type address = zkevm_word_from_string(call_trace.get_child("to").data());
                        if (address >= 1 && address <= 0xa) {
                            std::vector<std::uint8_t> input =
                                byte_vector_from_hex_string(call_trace.get_child("input").data(), 2);
                            std::vector<std::uint8_t> output;
                            std::size_t precompile_gas = 0;
                            if (call_trace.get_child_optional("output"))
                                output = byte_vector_from_hex_string(call_trace.get_child("output").data(), 2);
                            if (call_trace.get_child_optional("gasUsed"))
                                precompile_gas =
                                    std::size_t(zkevm_word_from_string(call_trace.get_child("gasUsed").data()));
                            precompiles_cache[{std::size_t(address), input}] = {precompile_gas, output};
                            BOOST_LOG_TRIVIAL(trace)
                                << "load precompile " << std::hex << address << std::dec << " gas = " << precompile_gas
                                << std::endl
                                << " calldata = " << byte_vector_to_sparse_hex_string(input) << std::endl
                                << " returndata = " << byte_vector_to_sparse_hex_string(output);
                        }
                    }
                    if (call_trace.get_child_optional("calls")) {
                        for (const auto &ct : call_trace.get_child("calls")) {
                            load_call_trace(ct.second);
                        }
                    }
                }

                void load_state_diff(const boost::property_tree::ptree &state_diff) {
                    BOOST_LOG_TRIVIAL(trace) << "Load state diff";
                    for (const auto &[account_address, account] : state_diff) {
                        _existing_accounts.insert(zkevm_word_from_string(account_address.data()));
                        if (account.get_child_optional("balance") &&
                            account.get_child("balance").get_child_optional("+")) {
                            BOOST_LOG_TRIVIAL(trace) << "\tAccount " << account_address.data() << " not exist";
                            _existing_accounts.erase(zkevm_word_from_string(account_address.data()));
                        }
                        if (account.get_child_optional("balance") &&
                            account.get_child("balance").get_child_optional("*")) {
                            _existing_accounts.insert(zkevm_word_from_string(account_address.data()));
                        }
                    }
                }
            };

            class zkevm_vmtrace_trace_checker : public zkevm_basic_evm {
                using extended_integral_type =
                    boost::multiprecision::number<boost::multiprecision::backends::cpp_int_modular_backend<512>>;

            protected:
                std::size_t tx_order = 0;
                std::size_t call_id = 0;
                vmtrace_block_loader *loader;
                using ptree = boost::property_tree::ptree;
                struct trace_frame {
                    ptree::const_iterator next;
                    ptree::const_iterator end;
                    bool executing = false;
                    bool exceptional = false;
                    bool entered_child = false;
                };
                std::vector<trace_frame> trace_stack;

                void begin_frame(const ptree &trace, const char *path) {
                    static const ptree empty;
                    const auto &ops = trace.get_child(path, empty);
                    trace_stack.push_back({ops.begin(), ops.end()});
                }

                bool finish_frame() {
                    const auto &frame = trace_stack.back();
                    if (!check(frame.next == frame.end, "Trace contains opcodes after execution halted"))
                        return false;
                    trace_stack.pop_back();
                    return true;
                }

            public:
                zkevm_vmtrace_trace_checker(vmtrace_block_loader *_loader) :
                    loader(_loader), zkevm_basic_evm((abstract_block_loader *)_loader) {
                    zkevm_basic_evm::execute_blocks();
                }

                void start_block() override {
                    zkevm_basic_evm::start_block();
                    BOOST_LOG_TRIVIAL(trace) << "START BLOCK";
                    if (!execution_status)
                        return;
                }

                void start_transaction() override {
                    BOOST_LOG_TRIVIAL(trace) << "START TRANSACTION " << tx_order;
                    zkevm_basic_evm::start_transaction();
                    if (!execution_status)
                        return;
                    begin_frame(loader->get_tx_trace_tree(tx_order), "vmTrace.ops");
                }

                void start_call() override {
                    BOOST_LOG_TRIVIAL(trace) << "START CALL " << call_id;
                    trace_stack.back().entered_child = true;
                    begin_frame(trace_stack.back().next->second, "sub.ops");
                    zkevm_basic_evm::start_call();
                }

                void execute_opcode() override {
                    check_opcode([this] { zkevm_basic_evm::execute_opcode(); });
                }

                void exceptional_halt(zkevm_opcode reason) override {
                    // Stack and gas checks may halt before execute_opcode is entered.
                    trace_stack.back().exceptional = true;
                    if (trace_stack.back().executing) {
                        zkevm_basic_evm::exceptional_halt(reason);
                    } else {
                        check_opcode([&] { zkevm_basic_evm::exceptional_halt(reason); });
                    }
                }

                template<typename Execute>
                void check_opcode(Execute execute) {
                    if (trace_stack.back().next == trace_stack.back().end) {
                        // Clients may omit the implicit STOP after falling off the bytecode.
                        if (pc >= bytecode.size()) {
                            execute();
                            return;
                        }
                        // Erigon also omits a terminal INVALID. Execute the actual byte and verify the failure.
                        if (!check(bytecode[pc] == 0xfe, "Execution reached an opcode missing from the trace"))
                            return;
                        auto &frame = trace_stack.back();
                        frame.executing = true;
                        execute();
                        frame.executing = false;
                        if (!check(frame.exceptional && is_end_call && call_status == 0 && gas == 0,
                                   "Omitted INVALID did not halt exceptionally"))
                            return;
                        if (trace_stack.size() == 1) {
                            const auto &record = loader->get_tx_list(tx_order);
                            if (const auto receipt = record.get_optional<std::string>("receipt.status")) {
                                if (!check(zkevm_word_from_string(*receipt) == 0,
                                           "INVALID disagrees with receipt status"))
                                    return;
                            }
                            if (const auto call = record.get_child_optional("execution_trace.call_trace")) {
                                check(call->get<std::string>("error", "").find("invalid opcode") != std::string::npos,
                                      "INVALID disagrees with call trace");
                            }
                        }
                        return;
                    }

                    const auto &op = trace_stack.back().next->second;
                    const auto &name = op.get_child("op").data();
                    BOOST_LOG_TRIVIAL(debug)
                        << opcode_from_number(current_opcode) << " tx_order = " << tx_order
                        << " call_order = " << call_id << " pc = " << pc << " gas = " << gas
                        << " call_context_address = " << std::hex << call_context_address << std::dec;
                    if (!check_equal(pc, op.get<std::size_t>("pc"), "Wrong pc"))
                        return;
                    // EIP-4399 renamed DIFFICULTY to PREVRANDAO without changing byte 0x44.
                    const bool matches = opcode_to_string(opcode_from_number(current_opcode)) == name ||
                                         (current_opcode == 0x44 && name == "PREVRANDAO");
                    if (!check(matches, "Wrong opcode in trace: " + name))
                        return;

                    trace_stack.back().executing = true;
                    trace_stack.back().entered_child = false;
                    execute();
                    if (!execution_status)
                        return;
                    auto &frame = trace_stack.back();
                    frame.executing = false;
                    const auto sub = op.get_child_optional("sub.ops");
                    if (!check(!sub || sub->empty() || frame.entered_child, "Trace contains an unexecuted child frame"))
                        return;
                    const auto &ex = op.get_child("ex");
                    if (!check((ex.data() == "null") == frame.exceptional, "Opcode exception disagrees with trace"))
                        return;
                    if (!frame.exceptional) {
                        if (!check(bool(op.get_optional<std::size_t>("cost")), "Missing opcode gas cost"))
                            return;
                        if (!check_equal(gas, ex.get<std::size_t>("used"), "Wrong gas"))
                            return;
                        if (const auto pushed = ex.get_child_optional("push")) {
                            const auto words = zkevm_word_vector_from_ptree(*pushed);
                            if (!check(words.size() <= stack.size() &&
                                           std::equal(words.rbegin(), words.rend(), stack.rbegin()),
                                       "Wrong stack"))
                                return;
                        }
                        if (const auto data = ex.get_optional<std::string>("mem.data")) {
                            const auto bytes = byte_vector_from_hex_string(*data, 2);
                            const auto offset = ex.get<std::size_t>("mem.off");
                            if (!check(offset <= memory.size() && bytes.size() <= memory.size() - offset &&
                                           std::equal(bytes.begin(), bytes.end(), memory.begin() + offset),
                                       "Wrong memory"))
                                return;
                        }
                    }
                    ++frame.next;
                }

                virtual void end_call() override {
                    BOOST_LOG_TRIVIAL(trace) << "END CALL " << call_id;
                    if (!finish_frame())
                        return;
                    zkevm_basic_evm::end_call();
                    if (!execution_status)
                        return;
                    call_id++;
                }

                void end_transaction() override {
                    BOOST_LOG_TRIVIAL(trace) << "END transaction" << std::endl << std::endl;
                    if (!finish_frame())
                        return;
                    zkevm_basic_evm::end_transaction();
                    if (!execution_status)
                        return;
                    tx_order++;
                    call_id++;
                }

                void end_block() override {
                    trace_stack.clear();
                    zkevm_basic_evm::end_block();
                    if (!execution_status)
                        return;
                    BOOST_LOG_TRIVIAL(trace) << "END BLOCK";
                }
            };
        }    // namespace bbf
    }    // namespace blueprint
}    // namespace nil
