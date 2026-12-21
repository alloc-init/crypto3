//---------------------------------------------------------------------------//
// Copyright (c) 2026 Alloc Init Labs Inc.
// Copyright (c) 2026 [[alloc]init]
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

#ifndef CRYPTO3_ZK_R1CS_BUILDER_HPP
#define CRYPTO3_ZK_R1CS_BUILDER_HPP

#include <array>
#include <concepts>
#include <cstddef>
#include <functional>
#include <limits>
#include <ranges>
#include <span>
#include <stdexcept>

#include <nil/crypto3/zk/snark/arithmetization/constraint_satisfaction_problems/r1cs.hpp>

namespace nil::crypto3::zk::snark {

    /**
     * Describe a circuit once and run it first to emit constraints and then to append the witness.
     * Wire 0 is one. Public inputs occupy the next indices, followed by existing auxiliary inputs.
     * Only wire identities and public constants may affect the wiring. Sequence calls that allocate
     * wires or emit rows in separate statements, since C++ does not order function arguments.
     *
     * @code
     * using builder = r1cs_builder<Field>;
     * auto circuit = [](auto &b) {
     *     auto x = b.bit(1);
     *     auto y = b.bit(2);
     *     return b.materialize(b.xor_bits(x, y));
     * };
     * r1cs_constraint_system<Field> system;
     * system.primary_input_size = 2;
     * builder constraints(system);
     * auto output = circuit(constraints);
     * r1cs_primary_input<Field> primary {1, 0};
     * r1cs_auxiliary_input<Field> auxiliary;
     * builder witness(primary, auxiliary);
     * auto same_output = circuit(witness);
     * @endcode
     *
     * The system or assignment storage must outlive this builder. Keep public inputs fixed
     * and disjoint from the growing auxiliary vector. Only append auxiliary wires. Resetting
     * the system or assignments invalidates all associated bits. A streaming system need only expose
     * primary_input_size, auxiliary_input_size and add_constraint(row). The builder never retains rows.
     */
    template<typename FieldType, typename ConstraintSystem = r1cs_constraint_system<FieldType>>
    class r1cs_builder {
    public:
        using field_type = FieldType;
        using value_type = typename field_type::value_type;
        using variable_type = math::linear_variable<field_type>;
        using combination_type = math::linear_combination<variable_type>;
        using constraint_type = r1cs_constraint<field_type>;
        using byte_type = std::array<variable_type, 8>;

        /** A constrained Boolean wire or its complement. Default construction gives constant false. */
        class bit_type {
            friend class r1cs_builder;
            variable_type wire_ {0};
            const void *owner_ = nullptr;
            // A streaming system and its first member can share an address across passes.
            bool witness_ = false;
            bool complemented_ = true;

            bit_type(variable_type wire, const r1cs_builder &builder) :
                wire_(wire), owner_(wire.index == 0 ? nullptr : builder.owner()),
                witness_(wire.index != 0 && builder.auxiliary_), complemented_(false) {
            }

        public:
            bit_type() = default;

            static bit_type constant(bool value) {
                bit_type result;
                result.complemented_ = !value;
                return result;
            }

            bool is_constant() const {
                return wire_.index == 0;
            }

            bool operator==(const bit_type &) const = default;

            bit_type negated() const {
                auto result = *this;
                result.complemented_ = !complemented_;
                return result;
            }

            combination_type expression() const {
                return complemented_ ? combination_type {variable_type {0}} - combination_type {wire_} :
                                       combination_type {wire_};
            }
        };

        explicit r1cs_builder(ConstraintSystem &system) : system_(&system) {
            (void)num_variables();
        }

        // Accept borrowed storage only. Empty braces stand for an empty primary input.
        template<typename Primary = std::span<const value_type, 0>>
            requires std::ranges::borrowed_range<Primary> && std::convertible_to<Primary, std::span<const value_type>>
        r1cs_builder(Primary &&primary, r1cs_auxiliary_input<field_type> &auxiliary) :
            primary_(primary), auxiliary_(&auxiliary) {
            const auto less = std::less<> {};
            if (!primary_.empty() && !auxiliary.empty() && less(primary_.data(), auxiliary.data() + auxiliary.size()) &&
                less(auxiliary.data(), primary_.data() + primary_.size())) {
                throw std::invalid_argument("Overlapping R1CS assignments");
            }
            (void)num_variables();
        }

        std::size_t num_variables() const {
            const auto primary = system_ ? system_->primary_input_size : primary_.size();
            const auto auxiliary = system_ ? system_->auxiliary_input_size : auxiliary_->size();
            // R1CS reserves one further index for the exclusive variable bound.
            if (auxiliary >= std::numeric_limits<std::size_t>::max() - primary) {
                throw std::length_error("Too many R1CS variables");
            }
            return primary + auxiliary;
        }

        /** Read a field element in a witness callback. Return a copy so appends cannot invalidate it. */
        value_type value(variable_type wire) const {
            if (!auxiliary_) {
                throw std::logic_error("No R1CS assignment while generating constraints");
            }
            check_wire(wire);
            if (wire.index == 0) {
                return value_type::one();
            }
            return wire.index <= primary_.size() ? primary_[wire.index - 1] :
                                                   (*auxiliary_)[wire.index - primary_.size() - 1];
        }

        bool value(bit_type bit) const {
            check_owner(bit);
            return (value(bit.wire_) == value_type::one()) != bit.complemented_;
        }

        /**
         * Append an unconstrained auxiliary wire. Supply its equation separately with enforce().
         * The callback runs only in the witness pass and must not change the circuit.
         */
        template<typename Assignment>
        variable_type allocate(Assignment assignment) {
            const auto index = num_variables() + 1;
            if (index == std::numeric_limits<std::size_t>::max()) {
                throw std::length_error("Too many R1CS variables");
            }
            if (system_) {
                ++system_->auxiliary_input_size;
            } else {
                auxiliary_->push_back(assignment());
            }
            return variable_type {index};
        }

        /** Emit A * B = C. Witness generation computes assignments and skips row checks. */
        void enforce(const combination_type &a, const combination_type &b, const combination_type &c) const {
            enforce([&] { return constraint_type {a, b, c}; });
        }

        /** Construct a row lazily. The callback must not emit rows or allocate wires. */
        template<typename MakeRow>
        void enforce(MakeRow make_row) const {
            if (system_) {
                auto row = make_row();
                normalize(row.a);
                normalize(row.b);
                normalize(row.c);
                system_->add_constraint(row);
            }
        }

        void assert_equal(const combination_type &a, const combination_type &b) const {
            enforce(a, variable_type {0}, b);
        }

        /** Allocate and constrain a field product of arbitrary linear combinations. */
        variable_type multiply(combination_type a, combination_type b) {
            normalize(a);
            normalize(b);
            const auto out = allocate([&] {
                struct assignment_view {
                    using value_type = typename field_type::value_type;
                    const r1cs_builder &builder;
                    value_type operator[](std::size_t index) const {
                        return builder.value(variable_type {index + 1});
                    }
                };
                const assignment_view assignment {*this};
                return a.evaluate(assignment) * b.evaluate(assignment);
            });
            if (system_) {
                system_->add_constraint({a, b, out});
            }
            return out;
        }

        /** Preflight all caller-supplied bits before appending rows or allocating new wires. */
        void validate_bit_input(variable_type wire) const {
            check_wire(wire);
            if (auxiliary_) {
                const auto v = value(wire);
                if (v != value_type::zero() && v != value_type::one()) {
                    throw std::invalid_argument("Non-Boolean R1CS input");
                }
            }
        }

        /** Constrain a caller-supplied wire to be Boolean, including on repeated use. */
        bit_type bit(variable_type wire) const {
            validate_bit_input(wire);
            if (system_) {
                system_->add_constraint({wire, wire, wire});
            }
            return {wire, *this};
        }

        template<typename Assignment>
        bit_type allocate_bit(Assignment assignment) {
            return bit(allocate([&] { return assignment() ? value_type::one() : value_type::zero(); }));
        }

        /** Bind a fresh, positive wire to a constant, even when no gate is otherwise necessary. */
        bit_type fixed_bit(bool v) {
            const auto out = new_bit([&] { return v; });
            if (system_) {
                system_->add_constraint({out.wire_, variable_type {0}, v ? value_type::one() : value_type::zero()});
            }
            return out;
        }

        /** Obtain a positive output wire. Negated views require a single binding equation. */
        variable_type materialize(bit_type input) {
            check_owner(input);
            if (!input.complemented_) {
                return input.wire_;
            }
            const auto out = new_bit([&] { return value(input); });
            if (system_) {
                system_->add_constraint({input.expression(), variable_type {0}, out.wire_});
            }
            return out.wire_;
        }

        /** Emit one XOR gate with a positive output, without folding constants or equal wires. */
        bit_type xor_gate(bit_type a, bit_type b) {
            check_owner(a);
            check_owner(b);
            const auto out = new_bit([&] { return value(a) != value(b); });
            if (system_) {
                // For Boolean inputs, 2ab = a + b - out.
                const auto x = a.expression();
                const auto y = b.expression();
                system_->add_constraint({x * value_type {2}, y, x + y - combination_type {out.wire_}});
            }
            return out;
        }

        /** Fold constants and equal wires, carrying negations through the XOR for free. */
        bit_type xor_bits(bit_type a, bit_type b) {
            check_owner(a);
            check_owner(b);
            if (a.is_constant()) {
                return a.complemented_ ? b : b.negated();
            }
            if (b.is_constant()) {
                return b.complemented_ ? a : a.negated();
            }
            if (a.wire_ == b.wire_) {
                return bit_type::constant(a.complemented_ != b.complemented_);
            }
            const bool complement = a.complemented_ != b.complemented_;
            a.complemented_ = b.complemented_ = false;
            auto out = xor_gate(a, b);
            out.complemented_ = complement;
            return out;
        }

        bit_type and_bits(bit_type a, bit_type b) {
            check_owner(a);
            check_owner(b);
            if (a.is_constant()) {
                return a.complemented_ ? bit_type {} : b;
            }
            if (b.is_constant()) {
                return b.complemented_ ? bit_type {} : a;
            }
            if (a.wire_ == b.wire_) {
                return a.complemented_ == b.complemented_ ? a : bit_type {};
            }
            const auto out = new_bit([&] { return value(a) && value(b); });
            if (system_) {
                system_->add_constraint({a.expression(), b.expression(), out.wire_});
            }
            return out;
        }

        bit_type select(bit_type choice, bit_type yes, bit_type no) {
            check_owner(choice);
            check_owner(yes);
            check_owner(no);
            if (yes == no) {
                return yes;
            }
            if (choice.is_constant()) {
                return choice.complemented_ ? no : yes;
            }
            const auto out = new_bit([&] { return value(value(choice) ? yes : no); });
            if (system_) {
                const auto fallback = no.expression();
                system_->add_constraint(
                    {choice.expression(), yes.expression() - fallback, combination_type {out.wire_} - fallback});
            }
            return out;
        }

    private:
        ConstraintSystem *system_ = nullptr;
        std::span<const value_type> primary_;
        r1cs_auxiliary_input<field_type> *auxiliary_ = nullptr;

        const void *owner() const {
            return system_ ? static_cast<const void *>(system_) : static_cast<const void *>(auxiliary_);
        }

        void check_wire(variable_type wire) const {
            if (wire.index > num_variables()) {
                throw std::invalid_argument("Unallocated R1CS wire");
            }
        }

        void check_owner(bit_type input) const {
            if (!input.is_constant() && (input.owner_ != owner() || input.witness_ != (auxiliary_ != nullptr))) {
                throw std::invalid_argument("R1CS bit belongs to a different circuit");
            }
            check_wire(input.wire_);
        }

        template<typename Assignment>
        bit_type new_bit(Assignment assignment) {
            return {allocate([&] { return assignment() ? value_type::one() : value_type::zero(); }), *this};
        }

        void normalize(combination_type &expression) const {
            const auto bound = num_variables() + 1;
            if (!expression.is_valid(bound)) {
                // Native variable arithmetic may yield unsorted or repeated indices.
                expression = combination_type {expression.terms};
                if (!expression.is_valid(bound)) {
                    throw std::invalid_argument("Unallocated wire in R1CS expression");
                }
            }
        }
    };

}    // namespace nil::crypto3::zk::snark

#endif    // CRYPTO3_ZK_R1CS_BUILDER_HPP
