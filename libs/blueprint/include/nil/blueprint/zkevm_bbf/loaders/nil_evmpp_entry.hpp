#pragma once

#include <algorithm>
#include <cstdint>
#include <limits>
#include <set>
#include <span>
#include <stdexcept>

#include <boost/multiprecision/cpp_int.hpp>
#include <nil/blueprint/zkevm_bbf/types/evmpp_transaction_gas.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_block_data.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_receipt_ssz.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_transaction_ssz.hpp>

namespace nil::blueprint::bbf {
    enum class nil_evmpp_entry_issue {
        insufficient_gas_limit,
        incompatible_receipt_gas,
        internal_delivery,
        external_authorization_and_nonce,
        deployment_destination
    };

    struct nil_evmpp_entry_report {
        std::uint64_t gas_limit, intrinsic_gas, receipt_gas_used;
        std::set<nil_evmpp_entry_issue> issues;
    };

    // Necessary admission checks for the d67cbbe replay adapter and this checkout's EVM++
    // transaction entry. The caller authenticates the header, body and tx/receipt pairing.
    // Passing the numeric tests alone cannot certify execution or a state-root transition.
    inline nil_evmpp_entry_report inspect_nil_evmpp_entry(std::span<const std::uint8_t> header,
                                                          std::span<const std::uint8_t>
                                                              tx,
                                                          std::span<const std::uint8_t>
                                                              receipt) {
        using layout = nil_block_data_roots<std::uint8_t>;
        layout::read(header);
        const auto shape = nil_transaction_shape::parse(tx);
        nil_receipt_shape::parse(receipt);
        const auto little = [](std::span<const std::uint8_t> bytes) {
            boost::multiprecision::uint256_t value = 0;
            for (auto i = bytes.rbegin(); i != bytes.rend(); ++i)
                value = (value << 8) | *i;
            return value;
        };
        const auto price = little(header.subspan(layout::gas_price_start, 32));
        if (!price)
            throw std::invalid_argument("Nil execution header has zero gas price");
        const auto destination = tx.subspan(nil_transaction_shape::to_offset, 20);
        const bool creation = std::ranges::all_of(destination, [](auto b) { return b == 0; });
        const auto data = tx.subspan(nil_transaction_shape::fixed_size, shape.data_size);
        // Nil's Uint256.div64 returns the low 64 quotient bits. The wire transaction
        // has no account/storage access list, hence zero entries in this mapping.
        const boost::multiprecision::uint256_t quotient = little(tx.subspan(1, 32)) / price;
        const auto gas = static_cast<std::uint64_t>(quotient & std::numeric_limits<std::uint64_t>::max());
        nil_evmpp_entry_report out {
            gas, evmpp_intrinsic_gas(data, creation), static_cast<std::uint64_t>(little(receipt.subspan(5, 8))), {}};
        if (gas < out.intrinsic_gas)
            out.issues.insert(nil_evmpp_entry_issue::insufficient_gas_limit);
        if (out.receipt_gas_used < out.intrinsic_gas || out.receipt_gas_used > gas) {
            out.issues.insert(nil_evmpp_entry_issue::incompatible_receipt_gas);
        }
        if (creation != ((shape.flags & 2u) != 0))
            out.issues.insert(nil_evmpp_entry_issue::deployment_destination);
        // No accepted whole-transaction mapping is defined for either Nil envelope. Preserve
        // these specific objections even for transactions with numerically compatible gas.
        out.issues.insert(shape.is_internal() ? nil_evmpp_entry_issue::internal_delivery :
                                                nil_evmpp_entry_issue::external_authorization_and_nonce);
        return out;
    }
}    // namespace nil::blueprint::bbf
