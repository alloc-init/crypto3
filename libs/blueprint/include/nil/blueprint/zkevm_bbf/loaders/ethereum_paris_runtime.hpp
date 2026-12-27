#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>
#include <nil/blueprint/zkevm_bbf/loaders/ethereum_l1_transfer.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/ethereum_l1_state.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/ethereum_paris_block_history.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/ethereum_paris_create.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/ethereum_paris_storage.hpp>

namespace nil::blueprint::bbf::ethereum_paris_detail {
    // Account reads see the transaction's initial gas purchase and value transfer.
    // No child calls can change these accounts during single-frame execution.
    struct paris_account_reads {
        paris_access_list &warm;
        const std::map<digest, bytes> &codes;
        std::function<ethereum_l1_account_fields(const ethereum_address &)> lookup;
        std::map<ethereum_address, ethereum_l1_account_fields> cache {};
        const digest empty_hash = ethereum_empty_code_hash;

        const ethereum_l1_account_fields *read(const integer &word, std::uint64_t &left) {
            ethereum_address address {};
            const auto low = big_endian(word & ((integer(1) << 160) - 1));
            std::copy_backward(low.begin(), low.end(), address.end());
            const std::uint64_t cost = warm.contains(address) ? 100 : 2600;
            if (left < cost)
                return nullptr;
            left -= cost;
            warm.try_emplace(address);
            if (auto it = cache.find(address); it != cache.end())
                return &it->second;
            return &cache.emplace(address, lookup(address)).first->second;
        }

        const bytes &code(const digest &hash) const {
            static const bytes empty;
            if (hash == empty_hash)
                return empty;
            const auto it = codes.find(hash);
            if (it == codes.end())
                throw std::invalid_argument("Missing authenticated Paris external code");
            return it->second;
        }
    };

    // The ordered verifier supplies the authenticated top-level environment.
    // A standalone computation cannot assume zero values for missing state.
    // Use a fresh journal and log vector per transaction. Discard both on failure.
    struct paris_runtime_context {
        const ethereum_paris_transfer &tx;
        const header &block;
        std::uint64_t chain_id;
        ethereum_rlp::integer balance;
        paris_storage &storage;
        std::vector<ethereum_receipt_log> &logs;
        paris_account_reads *accounts = nullptr;
        const ethereum_paris_block_history *history = nullptr;
    };

    struct runtime_result {
        std::uint64_t gas;
        bool success;
        bool reverted;
    };

    namespace runtime_detail {
        using ethereum_rlp::bytes;
        using ethereum_rlp::integer;
        inline const integer modulus = integer(1) << 256;
        inline const integer mask = modulus - 1;

        inline integer signed_word(const integer &a) {
            return bit_test(a, 255) ? a - modulus : a;
        }

        struct instruction {
            unsigned gas, inputs, outputs;
        };

        inline std::optional<instruction> describe(unsigned op) {
            if (op >= 0x60 && op <= 0x7f)
                return instruction {3, 0, 1};
            if (op >= 0x80 && op <= 0x8f)
                return instruction {3, op - 0x7f, op - 0x7e};
            if (op >= 0x90 && op <= 0x9f)
                return instruction {3, op - 0x8e, op - 0x8e};
            if (op >= 0xa0 && op <= 0xa4)
                return instruction {375 * (1 + op - 0xa0), 2 + op - 0xa0, 0};
            switch (op) {
                case 0x00:
                    return instruction {0, 0, 0};
                case 0x01:
                case 0x03:
                case 0x10:
                case 0x11:
                case 0x12:
                case 0x13:
                case 0x14:
                case 0x16:
                case 0x17:
                case 0x18:
                case 0x1a:
                case 0x1b:
                case 0x1c:
                case 0x1d:
                    return instruction {3, 2, 1};
                case 0x02:
                case 0x04:
                case 0x05:
                case 0x06:
                case 0x07:
                case 0x0b:
                    return instruction {5, 2, 1};
                case 0x08:
                case 0x09:
                    return instruction {8, 3, 1};
                case 0x0a:
                    return instruction {10, 2, 1};
                case 0x15:
                case 0x19:
                case 0x35:
                case 0x51:
                    return instruction {3, 1, 1};
                case 0x20:
                    return instruction {30, 2, 1};
                case 0x30:
                case 0x32:
                case 0x33:
                case 0x34:
                case 0x36:
                case 0x38:
                case 0x3a:
                case 0x3d:
                case 0x41:
                case 0x42:
                case 0x43:
                case 0x44:
                case 0x45:
                case 0x46:
                case 0x48:
                case 0x58:
                case 0x59:
                case 0x5a:
                    return instruction {2, 0, 1};
                case 0x37:
                case 0x39:
                case 0x3e:
                    return instruction {3, 3, 0};
                case 0x31:
                case 0x3b:
                case 0x3f:
                    return instruction {0, 1, 1};    // EIP-2929 account access price
                case 0x3c:
                    return instruction {0, 4, 0};
                case 0x40:
                    return instruction {20, 1, 1};
                case 0x47:
                    return instruction {5, 0, 1};
                case 0x54:
                    return instruction {0, 1, 1};
                case 0x55:
                    return instruction {0, 2, 0};
                case 0x50:
                    return instruction {2, 1, 0};
                case 0x52:
                case 0x53:
                    return instruction {3, 2, 0};
                case 0x56:
                    return instruction {8, 1, 0};
                case 0x57:
                    return instruction {10, 2, 0};
                case 0x5b:
                    return instruction {1, 0, 0};
                case 0xf3:
                case 0xfd:
                    return instruction {0, 2, 0};
                case 0xf0:    // CREATE
                case 0xf1:    // CALL
                case 0xf2:    // CALLCODE
                case 0xf4:    // DELEGATECALL
                case 0xf5:    // CREATE2
                case 0xfa:    // STATICCALL
                case 0xff:    // SELFDESTRUCT
                    throw std::invalid_argument("Unsupported Paris runtime opcode " + std::to_string(op));
                default:
                    return std::nullopt;    // Undefined in Paris, including PUSH0 and MCOPY.
            }
        }

        // Memory gas depends on the highest addressed byte. Sparse storage
        // avoids allocating the entire interval, including unused return data.
        struct memory {
            std::uint64_t words = 0;
            std::map<std::uint64_t, std::array<std::uint8_t, 32>> pages;

            bool expand(const integer &offset, const integer &length, std::uint64_t &left) {
                if (length == 0)
                    return true;
                const integer next = (offset + length + 31) / 32;
                if (next <= words)
                    return true;
                auto cost = [](const integer &n) -> integer { return 3 * n + n * n / 512; };
                const integer fee = cost(next) - cost(words);
                if (fee > left)
                    return false;
                left -= static_cast<std::uint64_t>(fee);
                // Even with UINT64_MAX gas the quadratic term bounds words below 2^37.
                words = static_cast<std::uint64_t>(next);
                return true;
            }

            std::uint8_t byte(std::uint64_t address) const {
                const auto p = pages.find(address / 32);
                return p == pages.end() ? 0 : p->second[address % 32];
            }
            void set(std::uint64_t address, std::uint8_t value) {
                pages[address / 32][address % 32] = value;
            }

            void clear(std::uint64_t begin, std::uint64_t end) {
                for (auto it = pages.lower_bound(begin / 32); it != pages.end() && it->first * 32 < end;) {
                    const auto page_start = it->first * 32;
                    if (begin <= page_start && end >= page_start + 32)
                        it = pages.erase(it);
                    else {
                        const auto first = std::max(begin, page_start) - page_start;
                        const auto last = std::min(end, page_start + 32) - page_start;
                        std::fill(it->second.begin() + first, it->second.begin() + last, 0);
                        ++it;
                    }
                }
            }
        };
    }    // namespace runtime_detail

    inline creation_result execute_paris_public_code(const ethereum_rlp::bytes &code,
                                                     const ethereum_rlp::bytes &calldata, std::uint64_t available,
                                                     const ethereum_rlp::integer &value, bool creating,
                                                     paris_runtime_context *context = nullptr) {
        using namespace runtime_detail;
        // Paris has no EIP-3860 initcode size or word charge. This cap bounds the prover.
        const std::size_t code_capacity = creating ? 128 * 1024 : 24576;
        if (code.size() > code_capacity)
            throw std::length_error("Paris code exceeds this prover's capacity");
        if (value < 0 || value >= modulus)
            throw std::invalid_argument("Invalid Paris call value");
        if (context && (context->balance < 0 || context->balance >= modulus || context->tx.effective_gas_price < 0 ||
                        context->tx.effective_gas_price >= modulus || context->block.base_fee < 0 ||
                        context->block.base_fee >= modulus))
            throw std::invalid_argument("Paris environment word exceeds uint256");
        std::vector<bool> destinations(code.size());
        for (std::size_t p = 0; p < code.size();) {
            const unsigned op = code[p++];
            if (op == 0x5b)
                destinations[p - 1] = true;
            if (op >= 0x60 && op <= 0x7f)
                p += op - 0x5f;
        }
        memory mem;
        std::vector<integer> stack;
        std::uint64_t left = available;
        const creation_result fault {available, false, {}, false};
        std::size_t copy_budget = 4 * 1024 * 1024;
        auto environment = [&]() -> paris_runtime_context & {
            if (!context)
                throw std::invalid_argument("Paris opcode requires an authenticated transaction context");
            return *context;
        };
        auto pop = [&]() -> integer {
            integer x = std::move(stack.back());
            stack.pop_back();
            return x;
        };
        auto push_word = [&](integer x) {
            x %= modulus;
            if (x < 0)
                x += modulus;
            stack.push_back(std::move(x));
        };
        std::size_t pc = 0, steps = 0;
        while (pc < code.size()) {
            if (++steps > 65536)
                throw std::length_error("Paris runtime exceeds this prover's instruction capacity");
            const auto opcode_pc = pc;
            const unsigned op = code[pc++];
            const auto spec = describe(op);
            if (!spec)
                return fault;
            if (stack.size() < spec->inputs || stack.size() - spec->inputs + spec->outputs > 1024 || left < spec->gas)
                return fault;
            left -= spec->gas;
            const bytes *external_code = nullptr;
            if (op == 0x31 || op == 0x3b || op == 0x3c || op == 0x3f) {
                auto *accounts = environment().accounts;
                if (!accounts)
                    throw std::invalid_argument("Missing authenticated Paris accounts");
                const auto *account = accounts->read(pop(), left);
                if (!account)
                    return fault;
                if (op == 0x31) {
                    stack.push_back(account->balance);
                } else if (op == 0x3f) {
                    const bool empty =
                        account->nonce == 0 && account->balance == 0 && account->code_hash == accounts->empty_hash;
                    stack.push_back(empty ? integer(0) : ethereum_rlp::from_big_endian(account->code_hash));
                } else {
                    external_code = &accounts->code(account->code_hash);
                    if (op == 0x3b)
                        stack.emplace_back(external_code->size());
                }
                if (op != 0x3c)
                    continue;
            }
            if (op >= 0x60 && op <= 0x7f) {
                integer operand = 0;
                for (unsigned n = 0; n < op - 0x5f; ++n, ++pc) {
                    operand <<= 8;
                    if (pc < code.size())
                        operand += code[pc];
                }
                stack.push_back(std::move(operand));
            } else if (op >= 0x80 && op <= 0x8f) {
                const integer copy = stack[stack.size() - spec->inputs];
                stack.push_back(copy);
            } else if (op >= 0x90 && op <= 0x9f) {
                std::swap(stack.back(), stack[stack.size() - spec->inputs]);
            } else if (op == 0x00)
                break;
            else if (op == 0xf3 || op == 0xfd) {
                const auto offset = pop(), size = pop();
                if (!mem.expand(offset, size, left))
                    return fault;
                if (op == 0xfd)
                    return {available - left, false, {}, true};
                if (!creating || size == 0)
                    return {available - left, true, {}, false};
                // EIP-170 and EIP-3541 apply to the code a constructor actually returns.
                if (size > 24576 || size * 200 > left)
                    return fault;
                const auto address = static_cast<std::uint64_t>(offset);
                if (mem.byte(address) == 0xef)
                    return fault;
                bytes runtime(static_cast<std::size_t>(size));
                for (std::size_t i = 0; i < runtime.size(); ++i)
                    runtime[i] = mem.byte(address + i);
                left -= 200 * runtime.size();
                return {available - left, true, std::move(runtime), false};
            } else if (op == 0x56 || op == 0x57) {
                const auto target = pop();
                if (op == 0x57 && pop() == 0)
                    continue;
                if (target >= code.size() || !destinations[static_cast<std::size_t>(target)])
                    return fault;
                pc = static_cast<std::size_t>(target);
            } else if (op == 0x5b)
                continue;
            else if (op == 0x50)
                stack.pop_back();
            else if (op == 0x30)
                stack.push_back(ethereum_rlp::from_big_endian(environment().tx.recipient));
            else if (op == 0x32 || op == 0x33)
                stack.push_back(ethereum_rlp::from_big_endian(environment().tx.sender));
            else if (op == 0x34)
                stack.push_back(value);
            else if (op == 0x36)
                stack.emplace_back(calldata.size());
            else if (op == 0x38)
                stack.emplace_back(code.size());
            else if (op == 0x3a)
                stack.push_back(environment().tx.effective_gas_price);
            else if (op == 0x3d)
                stack.emplace_back(0);
            else if (op == 0x3e) {
                // There are no child frames, so the return data buffer is empty.
                pop();
                if (pop() != 0 || pop() != 0)
                    return fault;
            } else if (op == 0x40) {
                const auto height = pop();
                const auto *history = environment().history;
                if (!history || history->number() != environment().block.number)
                    throw std::invalid_argument("Missing authenticated Paris block history");
                if (height >= history->number())
                    stack.emplace_back(0);
                else
                    stack.push_back(
                        ethereum_rlp::from_big_endian(w_to_8(history->query(static_cast<std::uint64_t>(height)))));
            } else if (op == 0x41)
                stack.push_back(ethereum_rlp::from_big_endian(environment().block.beneficiary));
            else if (op == 0x42)
                stack.emplace_back(environment().block.timestamp);
            else if (op == 0x43)
                stack.emplace_back(environment().block.number);
            else if (op == 0x44)
                stack.push_back(ethereum_rlp::from_big_endian(environment().block.prev_randao));
            else if (op == 0x45)
                stack.emplace_back(environment().block.gas_limit);
            else if (op == 0x46)
                stack.emplace_back(environment().chain_id);
            else if (op == 0x47)
                stack.push_back(environment().balance);
            else if (op == 0x48)
                stack.push_back(environment().block.base_fee);
            else if (op == 0x54) {
                integer word;
                if (!environment().storage.load(pop(), word, left))
                    return fault;
                stack.push_back(std::move(word));
            } else if (op == 0x55) {
                const auto key = pop();
                if (!environment().storage.store(key, pop(), left))
                    return fault;
            } else if (op == 0x20 || (op >= 0xa0 && op <= 0xa4)) {
                const auto offset = pop(), length = pop();
                const integer fee = op == 0x20 ? integer(6 * ((length + 31) / 32)) : integer(8 * length);
                if (!mem.expand(offset, length, left) || fee > left)
                    return fault;
                left -= static_cast<std::uint64_t>(fee);
                if (length > copy_budget)
                    throw std::length_error("Paris runtime exceeds this prover's materialized copy-byte capacity");
                bytes data(static_cast<std::size_t>(length));
                copy_budget -= data.size();
                const auto start = static_cast<std::uint64_t>(offset);
                for (std::size_t i = 0; i < data.size(); ++i)
                    data[i] = mem.byte(start + i);
                if (op == 0x20) {
                    const digest hash = crypto3::hash<ethereum_keccak>(data);
                    stack.push_back(ethereum_rlp::from_big_endian(hash));
                } else {
                    auto &event = environment().logs.emplace_back();
                    event.address = environment().tx.recipient;
                    event.data = std::move(data);
                    for (unsigned i = 0; i < op - 0xa0; ++i) {
                        const auto topic = ethereum_rlp::big_endian(pop());
                        if (topic.size() > 32)
                            throw std::invalid_argument("Paris log topic exceeds uint256");
                        auto &word = event.topics.emplace_back();
                        std::copy_backward(topic.begin(), topic.end(), word.end());
                    }
                }
            } else if (op == 0x58)
                stack.emplace_back(opcode_pc);
            else if (op == 0x59)
                stack.emplace_back(32 * mem.words);
            else if (op == 0x5a)
                stack.emplace_back(left);
            else if (op == 0x35) {
                const auto offset = pop();
                integer result = 0;
                if (offset < calldata.size()) {
                    auto start = static_cast<std::size_t>(offset);
                    const auto n = std::min<std::size_t>(32, calldata.size() - start);
                    for (std::size_t i = 0; i < n; ++i)
                        result = (result << 8) | calldata[start + i];
                    result <<= 8 * (32 - n);
                }
                stack.push_back(std::move(result));
            } else if (op == 0x37 || op == 0x39 || op == 0x3c) {
                const auto offset = pop(), source_offset = pop(), length = pop();
                const integer fee = 3 * ((length + 31) / 32);
                if (fee > left)
                    return fault;
                left -= static_cast<std::uint64_t>(fee);
                if (!mem.expand(offset, length, left))
                    return fault;
                if (length == 0)
                    continue;
                const auto address = static_cast<std::uint64_t>(offset);
                const auto size = static_cast<std::uint64_t>(length);
                const auto &source = external_code ? *external_code : op == 0x37 ? calldata : code;
                mem.clear(address, address + size);
                if (source_offset >= source.size())
                    continue;
                const auto first = static_cast<std::size_t>(source_offset);
                const auto n = std::min<std::uint64_t>(size, source.size() - first);
                if (n > copy_budget)
                    throw std::length_error("Paris runtime exceeds this prover's materialized copy-byte capacity");
                copy_budget -= static_cast<std::size_t>(n);
                for (std::size_t i = 0; i < n; ++i)
                    if (source[first + i])
                        mem.set(address + i, source[first + i]);
            } else if (op >= 0x51 && op <= 0x53) {
                const auto offset = pop();
                const unsigned n = op == 0x53 ? 1 : 32;
                if (!mem.expand(offset, n, left))
                    return fault;
                const auto address = static_cast<std::uint64_t>(offset);
                if (op == 0x51) {
                    integer result = 0;
                    for (unsigned i = 0; i < 32; ++i)
                        result = (result << 8) | mem.byte(address + i);
                    stack.push_back(std::move(result));
                } else {
                    auto word = pop();
                    for (unsigned i = n; i > 0; --i) {
                        mem.set(address + i - 1, static_cast<std::uint8_t>(word & 255));
                        word >>= 8;
                    }
                }
            } else {
                const integer a = pop();
                if (op == 0x15) {
                    stack.emplace_back(a == 0 ? 1 : 0);
                    continue;
                }
                if (op == 0x19) {
                    stack.push_back(mask ^ a);
                    continue;
                }
                const integer b = pop();
                switch (op) {
                    case 0x01:
                        push_word(a + b);
                        break;
                    case 0x02:
                        push_word(a * b);
                        break;
                    case 0x03:
                        push_word(a - b);
                        break;
                    case 0x04:
                        push_word(b == 0 ? integer(0) : integer(a / b));
                        break;
                    case 0x05:
                        push_word(b == 0 ? integer(0) : integer(signed_word(a) / signed_word(b)));
                        break;
                    case 0x06:
                        push_word(b == 0 ? integer(0) : integer(a % b));
                        break;
                    case 0x07:
                        push_word(b == 0 ? integer(0) : integer(signed_word(a) % signed_word(b)));
                        break;
                    case 0x08:
                    case 0x09: {
                        const auto m = pop();
                        const integer v = op == 0x08 ? integer(a + b) : integer(a * b);
                        push_word(m == 0 ? integer(0) : integer(v % m));
                        break;
                    }
                    case 0x0a: {
                        const auto fee = b == 0 ? 0u : 50u * (boost::multiprecision::msb(b) / 8 + 1);
                        if (fee > left)
                            return fault;
                        left -= fee;
                        push_word(boost::multiprecision::powm(a, b, modulus));
                        break;
                    }
                    case 0x0b: {
                        if (a >= 32) {
                            stack.push_back(b);
                            break;
                        }
                        const auto bits = 8 * (static_cast<unsigned>(a) + 1);
                        const integer low = (integer(1) << bits) - 1;
                        push_word(bit_test(b, bits - 1) ? integer(b | (mask ^ low)) : integer(b & low));
                        break;
                    }
                    case 0x10:
                        stack.emplace_back(a < b ? 1 : 0);
                        break;
                    case 0x11:
                        stack.emplace_back(a > b ? 1 : 0);
                        break;
                    case 0x12:
                        stack.emplace_back(signed_word(a) < signed_word(b) ? 1 : 0);
                        break;
                    case 0x13:
                        stack.emplace_back(signed_word(a) > signed_word(b) ? 1 : 0);
                        break;
                    case 0x14:
                        stack.emplace_back(a == b ? 1 : 0);
                        break;
                    case 0x16:
                        stack.push_back(a & b);
                        break;
                    case 0x17:
                        stack.push_back(a | b);
                        break;
                    case 0x18:
                        stack.push_back(a ^ b);
                        break;
                    case 0x1a:
                        push_word(a >= 32 ? integer(0) : integer((b >> (8 * (31 - static_cast<unsigned>(a)))) & 255));
                        break;
                    case 0x1b:
                        push_word(a >= 256 ? integer(0) : integer(b << static_cast<unsigned>(a)));
                        break;
                    case 0x1c:
                        push_word(a >= 256 ? integer(0) : integer(b >> static_cast<unsigned>(a)));
                        break;
                    case 0x1d: {
                        const auto n = a >= 256 ? 255u : static_cast<unsigned>(a);
                        push_word(signed_word(b) >> n);
                        break;
                    }
                    default:
                        throw std::logic_error("Incomplete Paris runtime opcode implementation");
                }
            }
        }
        return {available - left, true, {}, false};    // Falling off the bytecode executes STOP.
    }

    // A top-level ordinary call discards the return payload and records success and gas.
    inline runtime_result paris_runtime(const ethereum_rlp::bytes &code, const ethereum_rlp::bytes &calldata,
                                        std::uint64_t available, const ethereum_rlp::integer &value,
                                        paris_runtime_context *context = nullptr) {
        const auto result = execute_paris_public_code(code, calldata, available, value, false, context);
        return {result.gas, result.success, result.reverted};
    }

    inline creation_result paris_runtime_create(const ethereum_rlp::bytes &initcode, std::uint64_t available,
                                                const ethereum_rlp::integer &value, bool collision,
                                                paris_runtime_context *context = nullptr) {
        if (collision)
            return {available, false, {}, false};
        return execute_paris_public_code(initcode, {}, available, value, true, context);
    }
}    // namespace nil::blueprint::bbf::ethereum_paris_detail
