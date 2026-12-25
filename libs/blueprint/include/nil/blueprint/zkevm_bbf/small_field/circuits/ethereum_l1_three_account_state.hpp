#pragma once

#include <algorithm>
#include <array>
#include <numeric>
#include <stdexcept>
#include <vector>

#include <nil/blueprint/zkevm_bbf/loaders/ethereum_l1_state.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/keccak_single_block_bytes.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    struct ethereum_three_account_shape {
        std::array<std::uint8_t, 3> slots {};
        std::array<std::array<std::size_t, 3>, 2> account_sizes {};
        std::array<std::array<std::size_t, 3>, 2> nonce_sizes {};    // encoded RLP integer widths

        void validate() const {
            std::array<bool, 16> used {};
            for (auto slot : slots) {
                if (slot >= used.size() || used[slot])
                    throw std::invalid_argument("Invalid three-account trie branch");
                used[slot] = true;
            }
            // Canonical accounts always require long-string framing. The 37 extra
            // bytes are the leaf list prefix, the compact path and the value prefix.
            for (std::size_t side = 0; side < 2; ++side)
                for (std::size_t i = 0; i < 3; ++i) {
                    const auto n = account_sizes[side][i], nonce = nonce_sizes[side][i];
                    if (n < 70 || n > 98 || nonce == 0 || nonce > 9 || n <= 68 + nonce ||
                        (i != 0 && nonce != nonce_sizes[0][i]))
                        throw std::invalid_argument("Account RLP does not fit the Ethereum single-block leaf geometry");
                }
        }
    };

    template<typename Field, GenerationStage stage>
    class ethereum_l1_three_account_state : public generic_component<Field, stage> {
        using base = generic_component<Field, stage>;
        using hash = keccak_single_block_bytes<Field, stage>;
        using typename base::context_type;

    public:
        using typename base::table_params;
        using typename base::TYPE;
        using digest = typename hash::digest;
        struct input_type {
            std::array<digest, 2> roots;
            std::array<std::array<TYPE, 20>, 3> addresses;
            std::array<std::array<std::vector<TYPE>, 3>, 2> accounts;    // canonical account RLP bytes

            template<typename F>
            void visit(F f) {
                for (auto &root : roots)
                    for (auto &b : root)
                        f(b);
                for (auto &addr : addresses)
                    for (auto &b : addr)
                        f(b);
                for (auto &side : accounts)
                    for (auto &account : side)
                        for (auto &b : account)
                            f(b);
            }
        };

        static table_params get_minimal_requirements(const ethereum_three_account_shape &shape) {
            shape.validate();
            std::size_t rows = 18 + 3 * hash::get_rows(20) + 2 * hash::get_rows(115);
            std::size_t public_count = 64 + 60;
            for (const auto &side : shape.account_sizes)
                for (auto n : side) {
                    rows += hash::get_rows(n + 37);
                    public_count += n;
                }
            rows += (public_count + hash::witnesses - 1) / hash::witnesses;
            return {hash::witnesses, 1, 0, rows};
        }

        static void allocate_public_inputs(context_type &ctx, input_type &data,
                                           const ethereum_three_account_shape &shape) {
            shape.validate();
            for (std::size_t side = 0; side < 2; ++side)
                for (std::size_t i = 0; i < 3; ++i) {
                    const auto n = shape.account_sizes[side][i];
                    if constexpr (stage == GenerationStage::constraints)
                        data.accounts[side][i].resize(n);
                    if (data.accounts[side][i].size() != n)
                        throw std::invalid_argument("Unexpected public Ethereum account width");
                }
            std::size_t pos = 0;
            data.visit([&](auto &b) { ctx.allocate(b, 0, pos++, column_type::public_input); });
        }

        ethereum_l1_three_account_state(context_type &ctx, input_type data, const ethereum_three_account_shape &shape) :
            base(ctx, false) {
            std::size_t pos = 0;
            data.visit([&](auto &b) {
                b = local(b, pos % hash::witnesses, pos / hash::witnesses);
                ++pos;
            });
            std::size_t row = (pos + hash::witnesses - 1) / hash::witnesses;
            const auto &empty_code = ethereum_empty_code_hash;
            for (std::size_t i = 0; i < 3; ++i) {
                for (std::size_t side = 0; side < 2; ++side) {
                    const auto &a = data.accounts[side][i];
                    const auto nonce = shape.nonce_sizes[side][i], balance = a.size() - 68 - nonce;
                    this->constrain(a[0] - 0xf8);
                    this->constrain(a[1] - (a.size() - 2));
                    check_integer(a, 2, nonce, row++);
                    check_integer(a, 2 + nonce, balance, row++);
                    if (nonce == 1 && balance == 1) {
                        auto n = local(a[2], 0, row), b = local(a[3], 1, row);
                        nonzero(TYPE(256) - n - b, 2, row);
                    }
                    ++row;
                    this->constrain(a[a.size() - 66] - 0xa0);
                    this->constrain(a[a.size() - 33] - 0xa0);
                    for (std::size_t j = 0; j < empty_code.size(); ++j)
                        this->constrain(a[a.size() - 32 + j] - empty_code[j]);
                }
                const auto &old = data.accounts[0][i], &next = data.accounts[1][i];
                for (std::size_t j = 0; j < 32; ++j)
                    this->copy_constrain(old[old.size() - 65 + j], next[next.size() - 65 + j]);
                if (i != 0)
                    for (std::size_t j = 0; j < shape.nonce_sizes[0][i]; ++j)
                        this->copy_constrain(old[2 + j], next[2 + j]);
            }
            std::vector<std::size_t> columns(hash::witnesses);
            std::iota(columns.begin(), columns.end(), 0);
            auto hash_bytes = [&](std::span<const TYPE> bytes) {
                const auto n = hash::get_rows(bytes.size());
                auto sub = ctx.subcontext(columns, row, n);
                row += n;
                hash result(sub, bytes);
                return std::pair {result.result, std::array {result.first_nibble, result.leaf_first_byte}};
            };
            std::array<digest, 3> paths;
            for (std::size_t i = 0; i < 3; ++i) {
                auto [secure_key, nibbles] = hash_bytes(data.addresses[i]);
                this->constrain(nibbles[0] - shape.slots[i]);
                paths[i] = std::move(secure_key);
                paths[i][0] = nibbles[1];    // 0x3 followed by the first suffix nibble
            }
            for (std::size_t side = 0; side < 2; ++side) {
                std::array<digest, 3> leaves;
                for (std::size_t i = 0; i < 3; ++i) {
                    const auto &account = data.accounts[side][i];
                    // RLP([ hex-prefix(path), account-RLP-as-string ]).
                    std::vector<TYPE> leaf {TYPE(0xf8), TYPE(35 + account.size()), TYPE(0xa0)};
                    leaf.insert(leaf.end(), paths[i].begin(), paths[i].end());
                    leaf.emplace_back(0xb8);
                    leaf.emplace_back(account.size());
                    leaf.insert(leaf.end(), account.begin(), account.end());
                    leaves[i] = hash_bytes(leaf).first;
                }
                // RLP of 16 children and an empty value. Exactly three references
                // are 32-byte hashes, so the two-byte list prefix encodes 113.
                std::vector<TYPE> branch {TYPE(0xf8), TYPE(113)};
                for (std::size_t slot = 0; slot < 16; ++slot) {
                    const auto it = std::find(shape.slots.begin(), shape.slots.end(), slot);
                    if (it == shape.slots.end()) {
                        branch.emplace_back(0x80);
                    } else {
                        branch.emplace_back(0xa0);
                        const auto &leaf = leaves[it - shape.slots.begin()];
                        branch.insert(branch.end(), leaf.begin(), leaf.end());
                    }
                }
                branch.emplace_back(0x80);
                const auto root = hash_bytes(branch).first;
                for (std::size_t j = 0; j < root.size(); ++j)
                    this->copy_constrain(root[j], data.roots[side][j]);
            }
        }

    private:
        TYPE local(const TYPE &source, std::size_t col, std::size_t row) {
            TYPE value {};
            if constexpr (stage == GenerationStage::assignment)
                value = source;
            this->allocate(value, col, row);
            this->copy_constrain(value, source);
            return value;
        }
        void nonzero(const TYPE &value, std::size_t col, std::size_t row) {
            TYPE inverse {};
            if constexpr (stage == GenerationStage::assignment)
                if (value != 0)
                    inverse = value.inversed();
            this->allocate(inverse, col, row);
            this->constrain(value * inverse - 1);
        }
        void check_integer(const std::vector<TYPE> &a, std::size_t start, std::size_t width, std::size_t row) {
            if (width > 1)
                this->constrain(a[start] - (0x80 + width - 1));
            const auto b = local(a[start + (width > 1)], 0, row);
            if (width > 2) {
                nonzero(b, 1, row);    // The first payload byte must be nonzero.
                return;
            }
            // A one-byte RLP integer is 0x01..0x7f or 0x80 for zero. A
            // prefixed one-byte payload must be 0x80..0xff.
            const unsigned lower = width == 1 ? 1 : 128;
            TYPE unpacked = lower;
            for (unsigned j = 0; j < 7; ++j) {
                TYPE bit {};
                if constexpr (stage == GenerationStage::assignment)
                    bit = ((static_cast<unsigned>(b.to_integral()) - lower) >> j) & 1;
                this->allocate(bit, 1 + j, row);
                this->constrain(bit * (bit - 1));
                unpacked += (1u << j) * bit;
            }
            this->constrain(unpacked - b);
        }
    };

    // Both verifiers derive their public account values from the same typed state
    // transition. The caller supplies state roots from the independently authenticated headers.
    template<typename Field>
    auto ethereum_three_account_inputs(const ethereum_rlp::digest &before_root, const ethereum_rlp::digest &after_root,
                                       const std::array<ethereum_l1_account_change, 3> &changes) {
        using input = typename ethereum_l1_three_account_state<Field, GenerationStage::assignment>::input_type;
        ethereum_three_account_shape shape;
        input data {};
        std::copy(before_root.begin(), before_root.end(), data.roots[0].begin());
        std::copy(after_root.begin(), after_root.end(), data.roots[1].begin());
        for (std::size_t i = 0; i < 3; ++i) {
            const auto &change = changes[i];
            std::copy(change.address.begin(), change.address.end(), data.addresses[i].begin());
            shape.slots[i] = ethereum_state_detail::key_for(change.address).front();
            for (std::size_t side = 0; side < 2; ++side) {
                const auto &a = side ? change.after : change.before;
                shape.nonce_sizes[side][i] = ethereum_rlp::encode_uint(a.nonce).size();
                const auto encoded = ethereum_rlp::encode_list(
                    {ethereum_rlp::encode_uint(a.nonce), ethereum_rlp::encode_uint(a.balance),
                     ethereum_rlp::encode_bytes(a.storage_root), ethereum_rlp::encode_bytes(a.code_hash)});
                shape.account_sizes[side][i] = encoded.size();
                data.accounts[side][i].assign(encoded.begin(), encoded.end());
            }
        }
        shape.validate();
        return std::pair {shape, data};
    }
}    // namespace nil::blueprint::bbf::zkevm_small_field
