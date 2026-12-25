#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

#include <boost/multiprecision/cpp_int.hpp>

#include <nil/blueprint/bbf/generic.hpp>

namespace nil {
    namespace blueprint {
        namespace bbf {
            namespace zkevm_big_field {
                // Paris settlement applies sender, recipient and beneficiary updates in order.
                // Transfers consume fixed gas. Calls use the metered gas bound to their receipt.
                template<typename Field, GenerationStage stage, bool ContractCall, bool WithStatus = false>
                class ethereum_l1_settlement : public generic_component<Field, stage> {
                    using base = generic_component<Field, stage>;
                    using typename base::context_type;
                    using native_int = boost::multiprecision::cpp_int;
                    std::size_t row = 0;

                public:
                    using typename base::table_params;
                    using typename base::TYPE;
                    using word = std::array<TYPE, 4>; // little-endian uint64 limbs
                    static constexpr bool reproducible_setup = true;
                    static constexpr std::uint64_t transfer_gas = 21000;

                    struct input_type {
                        // Parent and child Keccak hashes, each high half followed by low half.
                        std::array<TYPE, 4> block_ids{};
                        TYPE tx_nonce{}, gas_limit{}, sender_nonce_before{}, sender_nonce_after{};
                        word value{}, base_fee{}, effective_gas_price{}, max_fee_per_gas{};
                        std::array<word, 3> before{}, after{}; // sender, recipient, beneficiary
                        TYPE gas_used{}; // Public for calls, fixed to 21,000 for empty transfers.
                        TYPE success{}; // In the public-code profile, 2 designates an explicit REVERT.

                        template<class F>
                        void visit(F f) {
                            for (auto &id: block_ids)
                                f(id);
                            f(tx_nonce);
                            f(gas_limit);
                            f(sender_nonce_before);
                            f(sender_nonce_after);
                            if constexpr (ContractCall)
                                f(gas_used);
                            if constexpr (WithStatus)
                                f(success);
                            for (auto *w: {&value, &base_fee, &effective_gas_price, &max_fee_per_gas})
                                for (auto &limb: *w)
                                    f(limb);
                            for (auto *state: {&before, &after})
                                for (auto &balance: *state)
                                    for (auto &limb: balance)
                                        f(limb);
                        }
                    };

                    static table_params get_minimal_requirements(bool = false) {
                        return {17, 1, 1, 257};
                    }

                    static void allocate_public_inputs(context_type &ctx, input_type &input, bool = false) {
                        std::size_t index = 0;
                        input.visit([&](TYPE &v) { ctx.allocate(v, 0, index++, column_type::public_input); });
                    }

                    ethereum_l1_settlement(context_type &ctx, input_type in, bool public_code = false) : base(
                        ctx, false) {
                        static_assert(Field::modulus_bits > 145,
                                      "Requires a field large enough for 64-bit limb products");
                        std::size_t index = 0;
                        in.visit([&](TYPE &v) {
                            const TYPE public_cell = v;
                            v = bounded(v, index++ < 4 ? 16 : 8);
                            this->copy_constrain(v, public_cell);
                        });

                        const TYPE zero = fixed(0), one = fixed(1);
                        TYPE used;
                        if constexpr (ContractCall)
                            used = in.gas_used;
                        else
                            used = fixed(transfer_gas);
                        const word zero_word{zero, zero, zero, zero};
                        this->copy_constrain(in.tx_nonce, in.sender_nonce_before);
                        auto before = local(in.sender_nonce_before, 0), after = local(in.sender_nonce_after, 1);
                        this->constrain(after - before - 1, "Sender nonce advances once");
                        ++row;

                        TYPE unused_gas{};
                        if constexpr (stage == GenerationStage::assignment) {
                            const auto limit = static_cast<std::uint64_t>(in.gas_limit.to_integral());
                            const auto consumed = static_cast<std::uint64_t>(used.to_integral());
                            unused_gas = limit >= consumed ? limit - consumed : 0;
                        }
                        unused_gas = bounded(unused_gas, 8);
                        auto limit = local(in.gas_limit, 0), unused = local(unused_gas, 1);
                        if constexpr (ContractCall) {
                            auto consumed = local(used, 2);
                            this->constrain(limit - unused - consumed, "Gas limit covers contract execution");
                        } else {
                            this->constrain(limit - unused - transfer_gas, "Gas limit covers the local transfer");
                        }
                        ++row;

                        // Up-front affordability uses the signed gas limit and fee cap even
                        // when the transaction uses less gas or pays a lower effective price.
                        auto reserve = difference(in.before[0], in.gas_limit, in.max_fee_per_gas, in.value);
                        sum_equals(in.gas_limit, in.max_fee_per_gas, in.value, reserve, in.before[0], zero);
                        auto tip = difference(in.effective_gas_price, one, in.base_fee, zero_word);
                        sum_equals(one, in.base_fee, tip, zero_word, in.effective_gas_price, zero);
                        auto headroom = difference(in.max_fee_per_gas, one, in.effective_gas_price, zero_word);
                        sum_equals(one, in.effective_gas_price, headroom, zero_word, in.max_fee_per_gas, zero);

                        word transferred = in.value;
                        if constexpr (WithStatus) {
                            auto outcome = local(in.success, 0);
                            auto remaining = local(unused_gas, 1);
                            TYPE success = outcome;
                            if (public_code) {
                                // 0 is exceptional halt, 1 is success and 2 is REVERT.
                                this->constrain(outcome * (outcome - 1) * (outcome - 2));
                                this->constrain((1 - outcome) * (2 - outcome) * remaining);
                                success = outcome * (2 - outcome);
                            } else {
                                this->constrain(success * (success - 1));
                                this->constrain((1 - success) * remaining);
                            }
                            for (std::size_t i = 0; i < transferred.size(); ++i) {
                                transferred[i] = success * local(in.value[i], 2 + i);
                                this->allocate(transferred[i], 6 + i, row);
                            }
                            ++row;
                        }
                        sum_equals(used, in.effective_gas_price, transferred, in.after[0], in.before[0], zero);
                        sum_equals(one, transferred, in.before[1], zero_word, in.after[1], zero);
                        sum_equals(used, tip, in.before[2], zero_word, in.after[2], zero);
                    }

                private:
                    TYPE fixed(std::uint64_t value) {
                        TYPE v{};
                        if constexpr (stage == GenerationStage::assignment)
                            v = value;
                        this->allocate(v, 0, row++);
                        this->constrain(v - value);
                        return v;
                    }

                    TYPE local(const TYPE &source, std::size_t col) {
                        TYPE v{};
                        if constexpr (stage == GenerationStage::assignment)
                            v = source;
                        this->allocate(v, col, row);
                        this->copy_constrain(v, source);
                        return v;
                    }

                    TYPE bounded(const TYPE &hint, std::size_t bytes) {
                        TYPE value{};
                        if constexpr (stage == GenerationStage::assignment)
                            value = hint;
                        this->allocate(value, 0, row);
                        TYPE packed{};
                        for (std::size_t i = bytes; i-- > 0;) {
                            TYPE byte{};
                            if constexpr (stage == GenerationStage::assignment)
                                byte = static_cast<unsigned>((value.to_integral() >> (8 * i)) & 255);
                            this->allocate(byte, 1 + i, row);
                            this->lookup(byte, "byte_range_table/full");
                            packed = packed * 256 + byte;
                        }
                        this->constrain(value - packed);
                        ++row;
                        return value;
                    }

                    static native_int integer(const word &limbs)
                        requires(stage == GenerationStage::assignment) {
                        native_int value = 0;
                        for (std::size_t i = limbs.size(); i-- > 0;)
                            value = (value << 64) + static_cast<std::uint64_t>(limbs[i].to_integral());
                        return value;
                    }

                    // Witness the nonnegative slack. sum_equals enforces its value, including
                    // the terminal carry, independently of this computation.
                    word difference(const word &total, const TYPE &factor, const word &cost, const word &extra) {
                        word slack{};
                        if constexpr (stage == GenerationStage::assignment) {
                            native_int value =
                                    integer(total) - static_cast<std::uint64_t>(factor.to_integral()) * integer(cost) -
                                    integer(extra);
                            if (value >= 0)
                                for (auto &limb: slack) {
                                    limb = static_cast<std::uint64_t>(value & UINT64_MAX);
                                    value >>= 64;
                                }
                        }
                        for (auto &limb: slack)
                            limb = bounded(limb, 8);
                        return slack;
                    }

                    // factor*x + y + z = result as integers in [0,2^256). All limb
                    // expressions and the 72-bit carry times 2^64 fit strictly below Fr.
                    void sum_equals(const TYPE &factor, const word &x, const word &y, const word &z, const word &result,
                                    const TYPE &zero) {
                        TYPE carry = zero;
                        const typename Field::value_type radix = typename Field::value_type(UINT64_MAX) + 1;
                        for (std::size_t i = 0; i < x.size(); ++i) {
                            TYPE next = zero;
                            if (i + 1 < x.size()) {
                                TYPE hint{};
                                if constexpr (stage == GenerationStage::assignment) {
                                    auto sum = factor * x[i] + y[i] + z[i] + carry;
                                    hint = typename Field::value_type(sum.to_integral() >> 64);
                                }
                                next = bounded(hint, 9);
                            }
                            auto m = local(factor, 0), a = local(x[i], 1), b = local(y[i], 2), c = local(z[i], 3);
                            auto lo = local(result[i], 4), incoming = local(carry, 5), outgoing = local(next, 6);
                            this->constrain(m * a + b + c + incoming - lo - outgoing * radix, "Wei settlement limb");
                            ++row;
                            carry = next;
                        }
                    }
                };

                template<typename Field, GenerationStage stage>
                using ethereum_l1_transfer = ethereum_l1_settlement<Field, stage, false>;

                template<typename Field, GenerationStage stage>
                using ethereum_l1_call_settlement = ethereum_l1_settlement<Field, stage, true>;
            }
        }
    }
} // namespace nil::blueprint::bbf::zkevm_big_field
