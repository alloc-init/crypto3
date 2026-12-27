#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <limits>
#include <map>
#include <set>
#include <stdexcept>
#include <string_view>
#include <utility>
#include <vector>

#include <nil/crypto3/algebra/curves/secp_k1.hpp>
#include <nil/blueprint/zkevm_bbf/types/mpt_policies.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/ethereum_paris_logs.hpp>
#include <nil/blueprint/zkevm_bbf/types/ethereum_hash.hpp>
#include <nil/blueprint/zkevm_bbf/types/ethereum_rlp.hpp>

namespace nil::blueprint::bbf {
    using ethereum_address = std::array<std::uint8_t, 20>;

    enum class ethereum_paris_profile { eth_transfer, erc20_approve };

    struct ethereum_paris_transfer {
        ethereum_rlp::digest parent_hash, block_hash, parent_state_root, state_root;
        ethereum_address sender, recipient, beneficiary;
        std::uint64_t nonce, gas_limit;
        ethereum_rlp::integer value, effective_gas_price, base_fee, max_fee_per_gas;
        std::uint64_t gas_used;
        ethereum_rlp::bytes calldata;
        bool is_creation = false;
    };

    namespace ethereum_paris_detail {
        using namespace ethereum_rlp;

        struct single_transaction_body {
            view header, transaction;
        };

        inline single_transaction_body parse_single_transaction_body(view encoded) {
            const auto body = split_list(encoded);
            if (body.size() != 3 || !split_list(body[2]).empty())
                throw std::invalid_argument("Expected a Paris block body with an empty ommers list");
            const auto transactions = split_list(body[1]);
            if (transactions.size() != 1)
                throw std::invalid_argument("Expected exactly one locally executed transaction");
            const auto tx = exact(transactions.front());
            if (!tx.list && (tx.payload.empty() || tx.payload.front() >= 0x80))
                throw std::invalid_argument("Invalid typed transaction in the Ethereum block body");
            return {body[0], tx.list ? tx.encoded : tx.payload};
        }

        template<std::size_t N>
        std::array<std::uint8_t, N> fixed_string(view encoded) {
            const auto payload = string_value(encoded);
            if (payload.size() != N)
                throw std::invalid_argument("Invalid width in Ethereum block or transaction");
            std::array<std::uint8_t, N> out {};
            std::copy(payload.begin(), payload.end(), out.begin());
            return out;
        }

        inline std::uint64_t uint64(view encoded) {
            return static_cast<std::uint64_t>(uint_value(encoded, 8));
        }

        struct header {
            digest previous, state, transactions, receipts;
            ethereum_address beneficiary;
            std::array<std::uint8_t, 256> bloom;
            std::uint64_t number, gas_limit, gas_used, timestamp;
            integer base_fee;
            digest prev_randao;
        };

        inline constexpr std::uint64_t mainnet_first_paris_block = 15537394;
        inline constexpr std::uint64_t mainnet_shanghai_time = 1681338455;
        // The terminal total difficulty is chain history, outside the RLP header.
        // At the transition use the independently known mainnet terminal PoW block.
        inline constexpr digest mainnet_terminal_pow_hash {
            0x55, 0xb1, 0x1b, 0x91, 0x83, 0x55, 0xb1, 0xef, 0x9c, 0x5d, 0xb8, 0x10, 0x30, 0x2e, 0xba, 0xd0,
            0xbf, 0x25, 0x44, 0x25, 0x5b, 0x53, 0x0c, 0xdc, 0xe9, 0x06, 0x74, 0xd5, 0x88, 0x7b, 0xb2, 0x86};
        enum class header_era { paris, terminal_pow };
        inline header parse_header(view encoded, header_era era = header_era::paris) {
            const auto fields = split_list(encoded);
            if (fields.size() != 16)
                throw std::invalid_argument("Expected a 16-field Paris execution header");
            static const digest empty_ommers = crypto3::hash<ethereum_keccak>(bytes {0xc0});
            const auto ommers = fixed_string<32>(fields[1]);
            const auto difficulty = uint_value(fields[7]);
            const auto nonce = fixed_string<8>(fields[14]);
            if (string_value(fields[12]).size() > 32 ||
                (era == header_era::paris &&
                 (ommers != empty_ommers || difficulty != 0 || nonce != decltype(nonce) {})) ||
                (era == header_era::terminal_pow && difficulty == 0))
                throw std::invalid_argument("Invalid fork-specific ommers, difficulty, nonce or extra data");
            const auto bloom = fixed_string<256>(fields[6]);
            header out {fixed_string<32>(fields[0]), fixed_string<32>(fields[3]), fixed_string<32>(fields[4]),
                        fixed_string<32>(fields[5]), fixed_string<20>(fields[2]), bloom,
                        uint64(fields[8]),           uint64(fields[9]),           uint64(fields[10]),
                        uint64(fields[11]),          uint_value(fields[15]),      fixed_string<32>(fields[13])};
            if (out.gas_limit < 5000 || out.gas_limit > std::numeric_limits<std::int64_t>::max() ||
                out.gas_used > out.gas_limit)
                throw std::invalid_argument("Invalid Ethereum header gas limits");
            return out;
        }

        inline integer child_base_fee(const header &parent) {
            const auto target = parent.gas_limit / 2;
            if (parent.gas_used == target)
                return parent.base_fee;
            if (parent.gas_used > target) {
                const integer delta = parent.base_fee * (parent.gas_used - target) / target / 8;
                return parent.base_fee + std::max(integer(1), delta);
            }
            return parent.base_fee - parent.base_fee * (target - parent.gas_used) / target / 8;
        }

        inline digest singleton_trie_root(view value) {
            const std::array<bytes, 1> records {bytes(value.begin(), value.end())};
            return mpt::ordered_trie_root<mpt::ethereum_state_trie_policy<>>(records);
        }

        inline bytes transfer_receipt(unsigned type, std::uint64_t cumulative_gas, bool success) {
            std::array<std::uint8_t, 256> bloom {};
            return paris_receipt(type, cumulative_gas, success, {}, bloom);
        }

        inline bytes successful_transfer_receipt(unsigned type, std::uint64_t cumulative_gas = 21000) {
            return transfer_receipt(type, cumulative_gas, true);
        }

        inline ethereum_address recover(const digest &message, const integer &r, const integer &s, unsigned parity,
                                        bool require_low_s = true) {
            using curve = nil::crypto3::algebra::curves::secp256k1;
            using fp = curve::base_field_type::value_type;
            using fr = curve::scalar_field_type::value_type;
            using point = curve::g1_type<>::value_type;
            using word = curve::scalar_field_type::integral_type;
            static const integer n("0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
            if (parity > 1 || r <= 0 || r >= n || s <= 0 || s >= n || (require_low_s && s > n / 2))
                throw std::invalid_argument("Invalid Ethereum secp256k1 signature scalars");
            // Ethereum yParity selects one of the two points with x = r. The
            // secp256k1 group has cofactor one, so every finite point is in G1.
            auto to_word = [](view data) {
                word result = 0;
                for (auto byte : data)
                    result = (result << 8) | byte;
                return result;
            };
            const auto signature_r = to_word(big_endian(r));
            const fp x {signature_r};
            const auto square = x * x * x + 7;
            if (!square.is_square())
                throw std::invalid_argument("Signature r has no secp256k1 point");
            auto y = square.sqrt();
            if (static_cast<unsigned>(y.to_integral() & 1) != parity)
                y = -y;
            const auto inverse = fr(signature_r).inversed();
            const auto z = fr(to_word(message));
            const auto recovered = point(x, y) * (fr(to_word(big_endian(s))) * inverse) - point::one() * (z * inverse);
            if (recovered.is_zero())
                throw std::invalid_argument("Signature recovered the point at infinity");
            const auto pub = recovered.to_affine();
            std::array<std::uint8_t, 64> uncompressed {};
            for (std::size_t i = 0; i < 32; ++i) {
                uncompressed[31 - i] = static_cast<std::uint8_t>((pub.X.to_integral() >> (8 * i)) & 255);
                uncompressed[63 - i] = static_cast<std::uint8_t>((pub.Y.to_integral() >> (8 * i)) & 255);
            }
            const digest hashed = crypto3::hash<ethereum_keccak>(uncompressed);
            ethereum_address sender;
            std::copy_n(hashed.begin() + 12, sender.size(), sender.begin());
            return sender;
        }

        enum class signed_call_scope { empty_transfer, approval, empty_code_call, ordered_settlement };

        using paris_access_list = std::map<ethereum_address, std::set<digest>>;

        inline std::pair<std::size_t, std::size_t> access_list_counts(view encoded, paris_access_list *warm = nullptr) {
            const auto entries = split_list(encoded);
            std::size_t slots = 0;
            for (auto item : entries) {
                const auto entry = split_list(item);
                if (entry.size() != 2)
                    throw std::invalid_argument("Invalid EIP-2930 access list entry");
                const auto address = fixed_string<20>(entry[0]);
                const auto keys = split_list(entry[1]);
                // An address-only entry still warms BALANCE and EXTCODE*.
                auto *warm_keys = warm ? &(*warm)[address] : nullptr;
                for (auto key : keys) {
                    const auto slot = fixed_string<32>(key);
                    if (warm_keys)
                        warm_keys->insert(slot);
                }
                slots += keys.size();    // Each key occupies 33 distinct bytes in encoded.
            }
            return {entries.size(), slots};
        }

        inline std::uint64_t authenticate_signed_call(view raw, std::uint64_t chain_id, unsigned type,
                                                      ethereum_paris_transfer &out, signed_call_scope scope,
                                                      paris_access_list *warm = nullptr) {
            const auto fields = split_list(type ? raw.subspan(1) : raw);
            const std::size_t arity = type == 2 ? 12 : (type == 1 ? 11 : 9);
            if (fields.size() != arity)
                throw std::invalid_argument("Unexpected signed Ethereum transaction field count");
            std::size_t pos = 0;
            if (type && uint_value(fields[pos++]) != chain_id)
                throw std::invalid_argument("Ethereum transaction belongs to a different chain");
            out.nonce = uint64(fields[pos++]);
            if (out.nonce == std::numeric_limits<std::uint64_t>::max())
                throw std::invalid_argument("Sender nonce cannot increment under EIP-2681");
            const integer priority = type == 2 ? uint_value(fields[pos++]) : integer(0);
            out.max_fee_per_gas = uint_value(fields[pos++]);
            if (out.max_fee_per_gas < priority || out.max_fee_per_gas < out.base_fee)
                throw std::invalid_argument("Ethereum transaction cannot cover the required fees");
            out.effective_gas_price = out.max_fee_per_gas;
            if (type == 2)
                out.effective_gas_price = std::min(out.max_fee_per_gas, integer(out.base_fee + priority));
            out.gas_limit = uint64(fields[pos++]);
            const auto to = fields[pos++];
            out.is_creation = string_value(to).empty();
            if (out.is_creation && scope != signed_call_scope::ordered_settlement)
                throw std::invalid_argument("Contract creation requires the ordered Paris settlement profile");
            if (!out.is_creation)
                out.recipient = fixed_string<20>(to);
            out.value = uint_value(fields[pos++]);
            const auto calldata = string_value(fields[pos++]);
            out.calldata.assign(calldata.begin(), calldata.end());
            if (scope == signed_call_scope::empty_transfer && !calldata.empty())
                throw std::invalid_argument("Expected empty calldata for the fixed-gas transfer profile");
            const auto [addresses, slots] =
                type ? access_list_counts(fields[pos++], warm) : std::pair<std::size_t, std::size_t> {};
            const bool variable_call =
                scope == signed_call_scope::empty_code_call || scope == signed_call_scope::ordered_settlement;
            if (!variable_call && addresses)
                throw std::invalid_argument("This transfer profile requires an empty access list");
            // EIP-2028 and EIP-2930. Duplicate addresses and storage keys are
            // charged each time they appear in the signed list.
            const auto zeros = static_cast<std::size_t>(std::ranges::count(calldata, std::uint8_t {0}));
            const integer intrinsic = (out.is_creation ? 53000 : 21000) + integer(4) * zeros +
                                      integer(16) * (calldata.size() - zeros) + integer(2400) * addresses +
                                      integer(1900) * slots;
            if (intrinsic > out.gas_limit)
                throw std::invalid_argument("Intrinsic gas exceeds signed gas limit");
            if (!out.is_creation && !variable_call) {
                const auto destination = from_big_endian(out.recipient);
                if (destination >= 1 && destination <= 9)
                    throw std::invalid_argument("Unsupported Paris precompile for this transaction profile");
            }
            std::vector<bytes> unsigned_fields;
            for (std::size_t i = 0; i < pos; ++i)
                unsigned_fields.emplace_back(fields[i].begin(), fields[i].end());
            integer v = uint_value(fields[pos++]);
            if (type == 0 && (v == 27 || v == 28)) {
                v -= 27;
            } else if (type == 0) {
                v -= integer(chain_id) * 2 + 35;
                unsigned_fields.push_back(encode_uint(chain_id));
                unsigned_fields.push_back(encode_uint(0));
                unsigned_fields.push_back(encode_uint(0));
            }
            if (v != 0 && v != 1)
                throw std::invalid_argument("Invalid Ethereum signature chain ID or y parity");
            const digest hash = crypto3::hash<ethereum_keccak>(typed_payload(type, encode_list(unsigned_fields)));
            out.sender = recover(hash, uint_value(fields[pos]), uint_value(fields[pos + 1]), static_cast<unsigned>(v));
            if (out.is_creation) {
                const digest address_hash =
                    crypto3::hash<ethereum_keccak>(encode_list({encode_bytes(out.sender), encode_uint(out.nonce)}));
                std::copy_n(address_hash.end() - out.recipient.size(), out.recipient.size(), out.recipient.begin());
            }
            return static_cast<std::uint64_t>(intrinsic);
        }

        inline void authenticate_transfer(view raw, std::uint64_t chain_id, unsigned type, ethereum_paris_transfer &out,
                                          ethereum_paris_profile profile = ethereum_paris_profile::eth_transfer) {
            authenticate_signed_call(raw, chain_id, type, out,
                                     profile == ethereum_paris_profile::eth_transfer ?
                                         signed_call_scope::empty_transfer :
                                         signed_call_scope::approval);
        }

        inline std::pair<header, header> validate_headers(view parent_rlp, view child_rlp,
                                                          const digest &expected_parent_hash,
                                                          const digest &expected_child_hash, std::uint64_t chain_id) {
            const digest parent_hash = crypto3::hash<ethereum_keccak>(parent_rlp.begin(), parent_rlp.end());
            const digest child_hash = crypto3::hash<ethereum_keccak>(child_rlp.begin(), child_rlp.end());
            if (parent_hash != expected_parent_hash || child_hash != expected_child_hash)
                throw std::invalid_argument("Ethereum header hash disagrees with the expected block identity");
            const auto child = parse_header(child_rlp);
            const bool transition = chain_id == 1 && child.number == mainnet_first_paris_block;
            if (transition && expected_parent_hash != mainnet_terminal_pow_hash)
                throw std::invalid_argument("Wrong Ethereum mainnet terminal proof-of-work anchor");
            const auto parent = parse_header(parent_rlp, transition ? header_era::terminal_pow : header_era::paris);
            if (chain_id == 1 && (child.number < mainnet_first_paris_block || child.timestamp >= mainnet_shanghai_time))
                throw std::invalid_argument("Ethereum mainnet block is outside this Paris execution profile");
            const auto gas_delta =
                std::max(parent.gas_limit, child.gas_limit) - std::min(parent.gas_limit, child.gas_limit);
            if (child.previous != expected_parent_hash || parent.number == std::numeric_limits<std::uint64_t>::max() ||
                child.number != parent.number + 1 || child.timestamp <= parent.timestamp ||
                gas_delta >= parent.gas_limit / 1024 || child.base_fee != child_base_fee(parent))
                throw std::invalid_argument("Invalid Ethereum Paris parent/child transition");
            return {parent, child};
        }

        inline unsigned transaction_type(view signed_tx) {
            if (signed_tx.empty())
                throw std::invalid_argument("Missing signed Ethereum transaction");
            const unsigned type = signed_tx.front() >= 0xc0 ? 0u : unsigned(signed_tx.front());
            if (signed_tx.front() < 0xc0 && type != 1 && type != 2)
                throw std::invalid_argument("Unsupported Ethereum transaction envelope");
            return type;
        }

        // The supported contract call emits Approval(owner, spender, amount).
        // Recreate its log and bloom from the signed ABI call and recovered sender.
        inline bytes approval_receipt(const ethereum_paris_transfer &tx, unsigned type, const header &child) {
            static constexpr std::array<std::uint8_t, 4> selector {0x09, 0x5e, 0xa7, 0xb3};
            const view calldata = tx.calldata;
            if (tx.value != 0 || calldata.size() != 68 || !std::ranges::equal(calldata.first(4), selector) ||
                !std::ranges::all_of(calldata.subspan(4, 12), [](auto b) { return b == 0; }))
                throw std::invalid_argument("Expected a nonpayable ERC20 approve(address,uint256) call");
            std::uint64_t intrinsic = 21000;
            for (auto byte : calldata)
                intrinsic += byte == 0 ? 4 : 16;
            if (child.gas_used < intrinsic || child.gas_used > tx.gas_limit)
                throw std::invalid_argument("Gas used is outside the signed transaction budget");
            constexpr std::string_view event = "Approval(address,address,uint256)";
            const digest signature = crypto3::hash<ethereum_keccak>(event.begin(), event.end());
            digest owner {}, spender {};
            std::copy(tx.sender.begin(), tx.sender.end(), owner.begin() + 12);
            std::copy_n(calldata.begin() + 4, spender.size(), spender.begin());
            const ethereum_receipt_log approval {
                tx.recipient, {signature, owner, spender}, bytes(calldata.end() - 32, calldata.end())};
            std::array<std::uint8_t, 256> bloom {};
            auto receipt = paris_receipt(type, child.gas_used, true, {approval}, bloom);
            if (bloom != child.bloom)
                throw std::invalid_argument("Approval log bloom differs from the block");
            return receipt;
        }
    }    // namespace ethereum_paris_detail

    // Public verification: trusted chain/fork context and expected block identities
    // are supplied by the verifier. Return only authenticated inputs to the state proof.
    inline ethereum_paris_transfer
        validate_ethereum_paris_transfer(ethereum_rlp::view parent_rlp, ethereum_rlp::view child_rlp,
                                         ethereum_rlp::view signed_tx, ethereum_rlp::view receipt,
                                         const ethereum_rlp::digest &expected_parent_hash,
                                         const ethereum_rlp::digest &expected_child_hash, std::uint64_t chain_id,
                                         ethereum_paris_profile profile = ethereum_paris_profile::eth_transfer) {
        using namespace ethereum_paris_detail;
        const auto [parent, child] =
            validate_headers(parent_rlp, child_rlp, expected_parent_hash, expected_child_hash, chain_id);
        const auto type = transaction_type(signed_tx);
        if (child.transactions != singleton_trie_root(signed_tx) || child.receipts != singleton_trie_root(receipt))
            throw std::invalid_argument("Ethereum block does not commit to this one successful transfer and receipt");
        ethereum_paris_transfer out {};
        out.parent_hash = expected_parent_hash;
        out.block_hash = expected_child_hash;
        out.parent_state_root = parent.state;
        out.state_root = child.state;
        out.beneficiary = child.beneficiary;
        out.base_fee = child.base_fee;
        out.gas_used = child.gas_used;
        authenticate_transfer(signed_tx, chain_id, type, out, profile);
        if (profile == ethereum_paris_profile::eth_transfer) {
            if (child.bloom != std::array<std::uint8_t, 256> {} || child.gas_used != 21000 ||
                !std::ranges::equal(receipt, transfer_receipt(type, 21000, true)))
                throw std::invalid_argument("Invalid transfer gas, bloom or receipt");
        } else if (!std::ranges::equal(receipt, approval_receipt(out, type, child))) {
            throw std::invalid_argument("ERC20 approval receipt differs from the authenticated call");
        }
        if (out.gas_limit > child.gas_limit)
            throw std::invalid_argument("Ethereum transaction gas limit exceeds the block gas pool");
        return out;
    }
}    // namespace nil::blueprint::bbf
