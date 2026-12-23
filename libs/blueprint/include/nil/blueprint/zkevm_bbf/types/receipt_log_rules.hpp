#pragma once

#include <cstddef>
#include <nil/blueprint/zkevm_bbf/types/evm_execution_protocol.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_receipt_ssz.hpp>

namespace nil::blueprint::bbf {
    using receipt_log_rules = evm_execution_protocol;

    inline bool receipt_logs_fit_protocol(receipt_log_rules rules, std::size_t count, std::size_t data_size) {
        return rules == receipt_log_rules::ethereum_paris ||
               (count <= nil_receipt_shape::list_limit && data_size <= nil_receipt_shape::log_shape::data_limit);
    }

    inline bool receipt_execution_opcode_allowed(receipt_log_rules rules, std::size_t opcode) {
        return execution_opcode_available(rules, opcode);
    }
}    // namespace nil::blueprint::bbf
