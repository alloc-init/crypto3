#pragma once

#include <algorithm>
#include <stdexcept>
#include <vector>

#include <nil/blueprint/bbf/generic.hpp>

namespace nil {
    namespace blueprint {
        namespace bbf {
            namespace zkevm_big_field {
                // The verifier specializes this circuit on code, reachable control flow and
                // memory geometry. Each specialization of an EVM operand emits an equality.
                struct ethereum_path_gate {
                    char operation;
                    std::size_t lhs, rhs;
                };

                struct ethereum_path_shape {
                    std::size_t inputs{};
                    std::vector<ethereum_path_gate> gates;
                };

                template<typename Field, GenerationStage stage>
                class ethereum_l1_execution_path : public generic_component<Field, stage> {
                    using base = generic_component<Field, stage>;
                    using typename base::context_type;

                public:
                    using typename base::table_params;
                    using typename base::TYPE;
                    static constexpr bool reproducible_setup = true;

                    struct input_type {
                        std::vector<TYPE> values;

                        template<class F>
                        void visit(F f) {
                            for (auto &v: values)
                                f(v);
                        }
                    };

                    static table_params get_minimal_requirements(const ethereum_path_shape &s) {
                        return {9, 1, 1, std::max({std::size_t(257), s.inputs + 1, s.gates.size() + 3})};
                    }

                    static void allocate_public_inputs(context_type &ctx, input_type &in,
                                                       const ethereum_path_shape &s) {
                        in.values.resize(s.inputs);
                        for (std::size_t i = 0; i < s.inputs; ++i)
                            ctx.allocate(in.values[i], 0, i, column_type::public_input);
                    }

                    ethereum_l1_execution_path(context_type &ctx, const input_type &in,
                                               const ethereum_path_shape &s) : base(ctx, false) {
                        std::vector<TYPE> wires;
                        for (unsigned i = 0; i < 2; ++i) {
                            TYPE v{};
                            if constexpr (stage == GenerationStage::assignment)
                                v = i;
                            this->allocate(v, 0, i);
                            this->constrain(v - i);
                            wires.push_back(v);
                        }
                        std::size_t row = 2;
                        for (const auto &[op, a, b]: s.gates) {
                            if (op == 'B') {
                                auto byte = local(in.values.at(a), 0, row);
                                this->lookup(byte, "byte_range_table/full");
                                TYPE acc{};
                                for (unsigned bit = 0; bit < 8; ++bit) {
                                    TYPE v{};
                                    if constexpr (stage == GenerationStage::assignment)
                                        v = static_cast<unsigned>((byte.to_integral() >> bit) & 1);
                                    this->allocate(v, 1 + bit, row);
                                    this->constrain(v * (v - 1));
                                    acc += v * (1u << bit);
                                    wires.push_back(v);
                                }
                                this->constrain(byte - acc);
                            } else if (op == '=') {
                                this->copy_constrain(wires.at(a), wires.at(b));
                            } else if (op == 'P') {
                                // Up to 31 big-endian bytes per field element. The verifier
                                // projects both slices from the published Keccak/ledger data.
                                this->copy_constrain(in.values.at(a), in.values.at(b));
                            } else if (op == '&' || op == '^') {
                                auto x = local(wires.at(a), 0, row), y = local(wires.at(b), 1, row);
                                TYPE z{};
                                if constexpr (stage == GenerationStage::assignment)
                                    z = op == '&' ? x * y : x + y - 2 * x * y;
                                this->allocate(z, 2, row);
                                if (op == '&')
                                    this->constrain(z - x * y);
                                else
                                    this->constrain(z - x - y + 2 * x * y);
                                wires.push_back(z);
                            } else
                                throw std::invalid_argument("Unknown execution gate");
                            ++row;
                        }
                    }

                private:
                    TYPE local(const TYPE &source, std::size_t col, std::size_t row) {
                        TYPE v{};
                        if constexpr (stage == GenerationStage::assignment)
                            v = source;
                        this->allocate(v, col, row);
                        this->copy_constrain(v, source);
                        return v;
                    }
                };
            }
        }
    }
} // namespace nil::blueprint::bbf::zkevm_big_field
