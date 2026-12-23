//---------------------------------------------------------------------------//
// Copyright (c) 2024 Elena Tatuzova   <e.tatuzova@nil.foundation>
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

#include <stdexcept>
#include <nil/blueprint/zkevm_bbf/input_generators/basic_input_generator.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/debugtt.hpp>

namespace nil::blueprint::bbf {
    // Normalize older captures that stored the initial accounts beside the blocks.
    inline boost::property_tree::ptree hardhat_blocks(const boost::property_tree::ptree &capture) {
        const auto blocks = capture.get_child_optional("blocks");
        if (!blocks)
            return capture;
        auto result = *blocks;
        bool first = true;
        for (auto &[hash, block] : result) {
            if (first && !block.get_child_optional("eth_accounts") && !block.get_child_optional("accounts")) {
                for (const auto key : {"eth_accounts", "accounts"})
                    if (const auto accounts = capture.get_child_optional(key))
                        block.add_child(key, *accounts);
            }
            first = false;
            for (const auto key : {"number", "timestamp", "difficulty", "baseFeePerGas", "parentHash"}) {
                const auto nested = std::string("block.") + key;
                if (!block.get_child_optional(nested))
                    block.put(nested, block.get<std::string>(key, "0"));
            }
            for (auto &[hash, transaction] : block.get_child("transactions")) {
                auto &tx = transaction.get_child("tx");
                if (!tx.get_child_optional("hash"))
                    tx.put("hash", hash);
                if (!tx.get_child_optional("gasPrice"))
                    tx.put("gasPrice.hex", "0x0");
                if (!tx.get_child_optional("value"))
                    tx.put("value.hex", "0x0");
            }
        }
        return result;
    }

    class checked_hardhat_capture {
    protected:
        debugtt_block_loader blocks_for_witness;

        checked_hardhat_capture(const boost::property_tree::ptree &blocks, evm_execution_protocol rules) :
            blocks_for_witness(blocks) {
            // Replay on a separate cursor before exporting the native prover witness.
            auto replay = blocks_for_witness;
            const debugtt_trace_checker trace(&replay, rules);
            if (!trace.get_execution_status())
                throw std::invalid_argument("Hardhat trace disagrees with EVM replay");
        }
    };

    class zkevm_hardhat_input_generator : private checked_hardhat_capture, public zkevm_basic_input_generator {
    public:
        explicit zkevm_hardhat_input_generator(const boost::property_tree::ptree &capture,
                                               evm_execution_protocol rules = evm_execution_protocol::nil_evmpp) :
            checked_hardhat_capture(hardhat_blocks(capture), rules), zkevm_basic_input_generator(&blocks_for_witness) {
            if (!get_execution_status())
                throw std::invalid_argument("Hardhat witness generation failed");
        }

        zkevm_hardhat_input_generator(const zkevm_hardhat_input_generator &) = delete;
        zkevm_hardhat_input_generator &operator=(const zkevm_hardhat_input_generator &) = delete;
    };
}    // namespace nil::blueprint::bbf
