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

#ifndef CRYPTO3_BLUEPRINT_R1CS_CIRCUIT_BUILDER_HPP
#define CRYPTO3_BLUEPRINT_R1CS_CIRCUIT_BUILDER_HPP

#include <array>
#include <concepts>
#include <cstddef>
#include <functional>
#include <limits>
#include <memory>
#include <ranges>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

#include <boost/multiprecision/integer.hpp>

#include <nil/crypto3/zk/snark/arithmetization/constraint_satisfaction_problems/r1cs.hpp>

namespace nil::blueprint::r1cs {

    namespace detail {
        template<typename Integer>
        concept integer_bound = !std::same_as<std::remove_cvref_t<Integer>, bool> && requires(const Integer &bound) {
            boost::multiprecision::msb(bound);
            boost::multiprecision::lsb(bound);
            boost::multiprecision::bit_test(bound, 0);
            // Modular residues can expose bit operations without representing integer bounds.
            requires std::numeric_limits<std::remove_cvref_t<Integer>>::is_integer ||
                         (boost::multiprecision::is_number_expression<std::remove_cvref_t<Integer>>::value &&
                          std::numeric_limits<typename std::remove_cvref_t<Integer>::result_type>::is_integer);
        };

        // A caller may pass a live size counter. Evaluate even lazy integer expressions once,
        // before allocations can change the integer used to generate this circuit.
        template<integer_bound Integer>
        auto evaluate_integer(const Integer &input) {
            if constexpr (boost::multiprecision::is_number_expression<Integer>::value) {
                return typename Integer::result_type(input);
            } else {
                return input;
            }
        }
    }    // namespace detail

    template<typename FieldType, typename ConstraintSystem>
    class arithmetic;

    /**
     * Describe a circuit once and run it first to emit constraints and then to append the witness.
     * Wire 0 is one. Public inputs occupy the next indices, followed by existing auxiliary inputs.
     * Only wire identities and public constants may affect the wiring. Sequence calls that allocate
     * wires or emit rows in separate statements, since C++ does not order function arguments.
     *
     * @code
     * using builder = nil::blueprint::r1cs::circuit_builder<Field>;
     * auto circuit = [](auto &b) {
     *     auto x = b.allocate_public([] { return Field::value_type::one(); });
     *     auto y = b.allocate_public([] { return Field::value_type::zero(); });
     *     auto a = b.bit(x);
     *     auto c = b.bit(y);
     *     return b.materialize(b.xor_bits(a, c));
     * };
     * nil::crypto3::zk::snark::r1cs_constraint_system<Field> system;
     * builder constraints(system);
     * auto output = circuit(constraints);
     * nil::crypto3::zk::snark::r1cs_primary_input<Field> primary;
     * nil::crypto3::zk::snark::r1cs_auxiliary_input<Field> auxiliary;
     * auto witness = builder::with_public_inputs(primary, auxiliary);
     * auto same_output = circuit(witness);
     * @endcode
     *
     * The system or assignment storage must outlive this builder. Keep public inputs disjoint
     * from the growing auxiliary vector. Only append wires and allocate all public inputs first. Resetting
     * the system or assignments invalidates all associated bits. A streaming system need only expose
     * primary_input_size, auxiliary_input_size and add_constraint(row). The builder never retains rows.
     */
    template<typename FieldType, typename ConstraintSystem = crypto3::zk::snark::r1cs_constraint_system<FieldType>>
    class circuit_builder {
        struct bit_origin {
            const void *storage = nullptr;
            const void *primary = nullptr;
            std::size_t extent = 0;

            bool operator==(const bit_origin &) const = default;
        };

    public:
        using field_type = FieldType;
        using value_type = typename field_type::value_type;
        using variable_type = crypto3::math::linear_variable<field_type>;
        using combination_type = crypto3::math::linear_combination<variable_type>;
        using constraint_type = crypto3::zk::snark::r1cs_constraint<field_type>;
        using byte_type = std::array<variable_type, 8>;
        using observer_type = std::function<void(std::string_view, const constraint_type &)>;

        /** A constrained Boolean wire or its complement. Default construction gives constant false. */
        class bit_type {
            friend class circuit_builder;
            variable_type wire_ {0};
            bit_origin owner_;
            // A streaming system and its first member can share an address across passes.
            bool witness_ = false;
            bool complemented_ = true;

            bit_type(variable_type wire, const circuit_builder &builder) :
                wire_(wire), owner_(wire.index == 0 ? bit_origin {} : builder.owner()),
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

        using bit_span = std::span<const bit_type>;

        /**
         * An optional diagnostic observer receives the qualified name and row immediately before
         * emission, including for a streaming system. Both arguments are borrowed for the call.
         * The observer must not mutate the system or generate further rows.
         */
        explicit circuit_builder(ConstraintSystem &system, observer_type observer = {}) : system_(&system) {
            (void)num_variables();
            if (observer) {
                observer_ = std::make_shared<observer_type>(std::move(observer));
            }
        }

        /**
         * Borrow fixed primary inputs. Their storage must stay valid and unchanged for the entire
         * pass. Use with_public_inputs() when growing this vector. Empty braces supply no inputs.
         */
        template<typename Primary = std::span<const value_type, 0>>
            requires std::ranges::borrowed_range<Primary> && std::convertible_to<Primary, std::span<const value_type>>
        circuit_builder(Primary &&primary, crypto3::zk::snark::r1cs_auxiliary_input<field_type> &auxiliary) :
            primary_(primary), auxiliary_(&auxiliary) {
            const auto less = std::less<> {};
            if (!primary_.empty() && !auxiliary.empty() && less(primary_.data(), auxiliary.data() + auxiliary.size()) &&
                less(auxiliary.data(), primary_.data() + primary_.size())) {
                throw std::invalid_argument("Overlapping R1CS assignments");
            }
            (void)num_variables();
        }

        /**
         * Allow allocate_public() to append values to an explicitly writable primary vector.
         * Child scopes and previously issued bits follow the same vector across reallocations.
         * Fixed and writable builders use distinct bit handles, even over the same input storage.
         */
        static circuit_builder with_public_inputs(crypto3::zk::snark::r1cs_primary_input<field_type> &primary,
                                                  crypto3::zk::snark::r1cs_auxiliary_input<field_type> &auxiliary) {
            if (&primary == &auxiliary) {
                throw std::invalid_argument("Overlapping R1CS assignments");
            }
            circuit_builder builder({}, auxiliary);
            builder.writable_primary_ = &primary;
            (void)builder.num_variables();
            return builder;
        }

        /**
         * Share the current circuit or witness in a child diagnostic namespace. The parent
         * remains unchanged, even on exceptions. Names never enter the constraint matrix.
         *
         * @code
         * nil::blueprint::r1cs::circuit_builder<Field> b(system, [](std::string_view path, const auto &row) {
         *     log_row(path, row);
         * });
         * auto fees = b.scoped("transaction").scoped("fees");
         * fees.assert_zero(difference, "balance"); // transaction/fees/balance
         * @endcode
         */
        [[nodiscard]] circuit_builder scoped(std::string_view name) const {
            auto result = *this;
            if (observer_ && !name.empty()) {
                result.prefix_ = qualified_name(name);
            }
            return result;
        }

        std::size_t num_variables() const {
            const auto primary = system_ ? system_->primary_input_size : primary_inputs().size();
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
            const auto inputs = primary_inputs();
            return wire.index <= inputs.size() ? inputs[wire.index - 1] : (*auxiliary_)[wire.index - inputs.size() - 1];
        }

        bool value(bit_type bit) const {
            check_owner(bit);
            return (value(bit.wire_) == value_type::one()) != bit.complemented_;
        }

        /** Evaluate a linear combination in a witness callback without copying either input vector. */
        value_type evaluate(const combination_type &expression) const {
            if (!auxiliary_) {
                throw std::logic_error("No R1CS assignment while generating constraints");
            }
            struct assignment_view {
                using value_type = typename field_type::value_type;
                const circuit_builder &builder;
                value_type operator[](std::size_t index) const {
                    return builder.value(variable_type {index + 1});
                }
            };
            return expression.evaluate(assignment_view {*this});
        }

        /** Append a public input before any auxiliary wires. Only the witness invokes the callback. */
        template<typename Assignment>
        variable_type allocate_public(Assignment assignment) {
            if (!system_ && !writable_primary_) {
                throw std::logic_error("Fixed R1CS primary input");
            }
            if (system_ ? system_->auxiliary_input_size != 0 : !auxiliary_->empty()) {
                throw std::logic_error("Public R1CS inputs must precede auxiliary wires");
            }
            const auto index = next_index();
            if (system_) {
                ++system_->primary_input_size;
            } else {
                writable_primary_->push_back(assignment());
            }
            return variable_type {index};
        }

        /**
         * Append an unconstrained auxiliary wire. Supply its equation separately with enforce().
         * The callback runs only in the witness pass and must not change the circuit.
         */
        template<typename Assignment>
        variable_type allocate(Assignment assignment) {
            const auto index = next_index();
            if (system_) {
                ++system_->auxiliary_input_size;
            } else {
                auxiliary_->push_back(assignment());
            }
            return variable_type {index};
        }

        /** Emit A * B = C. Witness generation computes assignments and skips row checks. */
        void enforce(const combination_type &a, const combination_type &b, const combination_type &c,
                     std::string_view name = {}) const {
            enforce([&] { return constraint_type {a, b, c}; }, name);
        }

        /** Construct a row lazily. The callback must not emit rows or allocate wires. */
        template<typename MakeRow>
        void enforce(MakeRow make_row, std::string_view name = {}) const {
            if (system_) {
                auto row = make_row();
                normalize(row.a);
                normalize(row.b);
                normalize(row.c);
                emit(row, name);
            }
        }

        void assert_equal(const combination_type &a, const combination_type &b, std::string_view name = {}) const {
            enforce(a, variable_type {0}, b, name);
        }

        /** Emit x = 0. As with assert_equal(), the caller checks satisfaction separately. */
        void assert_zero(const combination_type &x, std::string_view name = {}) const {
            assert_equal(x, value_type::zero(), name);
        }

        /** Require a == b when guard is true. As with assert_equal(), check satisfaction separately. */
        void assert_equal_if(bit_type guard, const combination_type &a, const combination_type &b,
                             std::string_view name = {}) const {
            check_owner(guard);
            const auto delta = difference(a, b);
            if (system_ && guard != bit_type {}) {
                emit({guard.expression(), delta, value_type::zero()}, name);
            }
        }

        /** Require a != b when guard is true. A failed active assertion throws std::domain_error in the witness. */
        void assert_not_equal_if(bit_type guard, const combination_type &a, const combination_type &b,
                                 std::string_view name = {}) {
            check_owner(guard);
            const auto delta = difference(a, b);
            if (guard != bit_type {}) {
                (void)inverse_if(guard, delta, name);
            }
        }

        /** Allocate and constrain a field product of arbitrary linear combinations. */
        variable_type multiply(combination_type a, combination_type b, std::string_view name = {}) {
            normalize(a);
            normalize(b);
            const auto out = allocate([&] { return evaluate(a) * evaluate(b); });
            if (system_) {
                emit({a, b, out}, name);
            }
            return out;
        }

        /**
         * Sum pairwise products of equally sized lists. Multiplication by a circuit constant
         * stays linear. An empty product list gives the zero expression.
         */
        combination_type inner_product(std::span<const combination_type> a, std::span<const combination_type> b,
                                       std::string_view name = {}) {
            if (a.size() != b.size()) {
                throw std::invalid_argument("Unequal R1CS inner product lengths");
            }
            // A later operand must not refer to a wire allocated for an earlier product.
            for (auto inputs : {a, b}) {
                for (const auto &input : inputs) {
                    for (const auto &term : input) {
                        check_wire(variable_type {term.index});
                    }
                }
            }
            std::vector<crypto3::math::linear_term<variable_type>> terms;
            const auto scalar = [](const auto &x) { return x.terms.size() == 1 && x.terms.front().index == 0; };
            for (std::size_t i = 0; i < a.size(); ++i) {
                if (a[i].terms.empty() || b[i].terms.empty()) {
                    continue;
                }
                if (scalar(a[i]) || scalar(b[i])) {
                    const bool left = scalar(a[i]);
                    const auto &coeff = (left ? a[i] : b[i]).terms.front().coeff;
                    for (const auto &term : left ? b[i] : a[i]) {
                        terms.emplace_back(term * coeff);
                    }
                } else {
                    terms.emplace_back(multiply(a[i], b[i], name));
                }
            }
            return combination_type {terms};
        }

        /** Raise a field expression to a public nonnegative integer power. The zeroth power is always one. */
        template<detail::integer_bound Integer>
        combination_type pow(combination_type base, const Integer &input, std::string_view name = {}) {
            const auto exponent = detail::evaluate_integer(input);
            if (exponent < 0) {
                throw std::invalid_argument("Negative R1CS exponent");
            }
            const auto width = exponent == 0 ? 0 : std::size_t(boost::multiprecision::msb(exponent)) + 1;
            return power(
                std::move(base), width,
                [&](std::size_t i) { return bit_type::constant(boost::multiprecision::bit_test(exponent, i)); }, name);
        }

        /** Raise a field expression to a checked little-endian exponent. Empty bits denote zero. */
        combination_type pow(combination_type base, bit_span exponent, std::string_view name = {}) {
            validate_bits(exponent);
            return power(std::move(base), exponent.size(), [&](std::size_t i) { return exponent[i]; }, name);
        }

        /** Select between arbitrary field expressions with a checked Boolean condition. */
        variable_type select(bit_type choice, combination_type yes, combination_type no, std::string_view name = {}) {
            check_owner(choice);
            normalize(yes);
            normalize(no);
            const auto out = allocate([&] { return evaluate(value(choice) ? yes : no); });
            if (system_) {
                emit({choice.expression(), yes - no, combination_type {out} - no}, name);
            }
            return out;
        }

        /**
         * Return the bit z = [x == 0]. For x != 0, x*z = 0 forces z = 0 and x*t = 1.
         * For x == 0, x*t = 1 - z forces z = 1, and z*t = 0 fixes the inverse hint too.
         */
        bit_type is_zero(combination_type x, std::string_view name = {}) {
            normalize(x);
            (void)next_index(2);
            const auto hint = allocate([&] {
                const auto input = evaluate(x);
                return input.is_zero() ? value_type::zero() : input.inversed();
            });
            const auto z = new_bit([&] { return value(hint).is_zero(); });
            if (system_) {
                emit({x, hint, z.negated().expression()}, name);
                emit({x, z.wire_, value_type::zero()}, name);
                emit({z.wire_, hint, value_type::zero()}, name);
            }
            return z;
        }

        bit_type is_equal(const combination_type &a, const combination_type &b, std::string_view name = {}) {
            return is_zero(difference(a, b), name);
        }

        bit_type is_not_equal(const combination_type &a, const combination_type &b, std::string_view name = {}) {
            return is_equal(a, b, name).negated();
        }

        /** Require x to have an inverse. A zero witness throws before appending a value. */
        variable_type inverse(combination_type x, std::string_view name = {}) {
            normalize(x);
            return inverse_if(bit_type::constant(true), x, name);
        }

        /** Allocate an inverse to certify x != 0. A zero witness throws std::domain_error. */
        void assert_nonzero(combination_type x, std::string_view name = {}) {
            (void)inverse(std::move(x), name);
        }

        /** Require an inverse even for 0/0. Witness generation throws std::domain_error on division by zero. */
        variable_type divide(combination_type numerator, combination_type denominator, std::string_view name = {}) {
            normalize(numerator);
            (void)next_index(2);
            const auto reciprocal = inverse(std::move(denominator), name);
            return multiply(std::move(numerator), reciprocal, name);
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

        /** Check that every bit belongs to this live circuit pass, including inputs that may fold away. */
        void validate_bits(bit_span bits) const {
            for (const auto &bit : bits) {
                check_owner(bit);
            }
        }

        /** Constrain a caller-supplied wire to be Boolean, including on repeated use. */
        bit_type bit(variable_type wire, std::string_view name = {}) const {
            validate_bit_input(wire);
            if (system_) {
                emit({wire, wire, wire}, name);
            }
            return {wire, *this};
        }

        template<typename Assignment>
        bit_type allocate_bit(Assignment assignment, std::string_view name = {}) {
            return bit(allocate([&] { return assignment() ? value_type::one() : value_type::zero(); }), name);
        }

        /** Bind a fresh, positive wire to a constant, even when no gate is otherwise necessary. */
        bit_type fixed_bit(bool v, std::string_view name = {}) {
            const auto out = new_bit([&] { return v; });
            if (system_) {
                emit({out.wire_, variable_type {0}, v ? value_type::one() : value_type::zero()}, name);
            }
            return out;
        }

        /** Obtain a positive output wire. Negated views require a single binding equation. */
        variable_type materialize(bit_type input, std::string_view name = {}) {
            check_owner(input);
            if (!input.complemented_) {
                return input.wire_;
            }
            const auto out = new_bit([&] { return value(input); });
            if (system_) {
                emit({input.expression(), variable_type {0}, out.wire_}, name);
            }
            return out.wire_;
        }

        /** Emit one XOR gate with a positive output, without folding constants or equal wires. */
        bit_type xor_gate(bit_type a, bit_type b, std::string_view name = {}) {
            check_owner(a);
            check_owner(b);
            const auto out = new_bit([&] { return value(a) != value(b); });
            if (system_) {
                // For Boolean inputs, 2ab = a + b - out.
                const auto x = a.expression();
                const auto y = b.expression();
                emit({x * value_type {2}, y, x + y - combination_type {out.wire_}}, name);
            }
            return out;
        }

        /** Fold constants and equal wires, carrying negations through the XOR for free. */
        bit_type xor_bits(bit_type a, bit_type b, std::string_view name = {}) {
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
            auto out = xor_gate(a, b, name);
            out.complemented_ = complement;
            return out;
        }

        bit_type and_bits(bit_type a, bit_type b, std::string_view name = {}) {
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
                emit({a.expression(), b.expression(), out.wire_}, name);
            }
            return out;
        }

        bit_type or_bits(bit_type a, bit_type b, std::string_view name = {}) {
            return and_bits(a.negated(), b.negated(), name).negated();
        }

        bit_type nand_bits(bit_type a, bit_type b, std::string_view name = {}) {
            return and_bits(a, b, name).negated();
        }

        /** Reduce a sequence of checked bits. Empty AND is true. Empty OR, XOR and NAND are false. */
        bit_type and_all(bit_span bits, std::string_view name = {}) {
            validate_bits(bits);
            auto result = bit_type::constant(true);
            for (auto bit : bits) {
                result = and_bits(result, bit, name);
            }
            return result;
        }

        bit_type or_all(bit_span bits, std::string_view name = {}) {
            validate_bits(bits);
            bit_type result;
            for (auto bit : bits) {
                result = or_bits(result, bit, name);
            }
            return result;
        }

        bit_type xor_all(bit_span bits, std::string_view name = {}) {
            validate_bits(bits);
            bit_type result;
            for (auto bit : bits) {
                result = xor_bits(result, bit, name);
            }
            return result;
        }

        bit_type nand_all(bit_span bits, std::string_view name = {}) {
            return and_all(bits, name).negated();
        }

        bit_type select(bit_type choice, bit_type yes, bit_type no, std::string_view name = {}) {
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
                emit({choice.expression(), yes.expression() - fallback, combination_type {out.wire_} - fallback}, name);
            }
            return out;
        }

    private:
        friend class arithmetic<FieldType, ConstraintSystem>;

        ConstraintSystem *system_ = nullptr;
        std::span<const value_type> primary_;
        crypto3::zk::snark::r1cs_primary_input<field_type> *writable_primary_ = nullptr;
        crypto3::zk::snark::r1cs_auxiliary_input<field_type> *auxiliary_ = nullptr;
        std::shared_ptr<observer_type> observer_;
        std::string prefix_;

        std::span<const value_type> primary_inputs() const {
            return writable_primary_ ? std::span<const value_type> {*writable_primary_} : primary_;
        }

        std::size_t next_index(std::size_t count = 1) const {
            const auto size = num_variables();
            if (count >= std::numeric_limits<std::size_t>::max() - size) {
                throw std::length_error("Too many R1CS variables");
            }
            return size + 1;
        }

        std::string qualified_name(std::string_view name) const {
            return prefix_.empty() ? std::string(name) : (prefix_ + '/').append(name);
        }

        void emit(const constraint_type &row, std::string_view name) const {
            if (observer_) {
                if (name.empty() || prefix_.empty()) {
                    (*observer_)(name.empty() ? std::string_view(prefix_) : name, row);
                } else {
                    (*observer_)(qualified_name(name), row);
                }
            }
            system_->add_constraint(row);
        }

        bit_origin owner() const {
            if (system_) {
                return {system_};
            }
            // Fixed spans with the same base can put the first auxiliary wire at different indices.
            // A writable vector has stable identity, while its data and size can change.
            if (writable_primary_) {
                return {auxiliary_, writable_primary_, std::dynamic_extent};
            }
            return {auxiliary_, primary_.empty() ? nullptr : primary_.data(), primary_.size()};
        }

        void check_wire(variable_type wire) const {
            if (wire.index > num_variables()) {
                throw std::invalid_argument("Unallocated R1CS wire");
            }
        }

        void check_owner(const bit_type &input) const {
            if (!input.is_constant() && (input.owner_ != owner() || input.witness_ != (auxiliary_ != nullptr))) {
                throw std::invalid_argument("R1CS bit belongs to a different circuit");
            }
            check_wire(input.wire_);
        }

        combination_type difference(combination_type a, combination_type b) const {
            normalize(a);
            normalize(b);
            return a - b;
        }

        variable_type inverse_if(bit_type guard, const combination_type &x, std::string_view name) {
            const auto out = allocate([&] {
                if (!value(guard)) {
                    return value_type::zero();
                }
                const auto input = evaluate(x);
                if (input.is_zero()) {
                    throw std::domain_error("Cannot invert zero in R1CS");
                }
                return input.inversed();
            });
            if (system_) {
                emit({x, out, guard.expression()}, name);
                if (!guard.is_constant()) {
                    // A disabled assertion fixes its inverse hint to zero even when x is zero.
                    emit({guard.negated().expression(), out, value_type::zero()}, name);
                }
            }
            return out;
        }

        template<typename ExponentBit>
        combination_type power(combination_type base, std::size_t width, ExponentBit bit_at, std::string_view name) {
            normalize(base);
            while (width && bit_at(width - 1) == bit_type {}) {
                --width;
            }
            const combination_type one {variable_type {0}};
            if (width == 0) {
                return one;
            }
            // Scan from the most significant bit, skipping gates only for circuit constants.
            const auto leading = bit_at(--width);
            auto result = leading.is_constant() ? base : combination_type {select(leading, base, one, name)};
            while (width) {
                const auto bit = bit_at(--width);
                result = multiply(result, result, name);
                if (bit != bit_type {}) {
                    const combination_type product {multiply(result, base, name)};
                    result = bit.is_constant() ? product : combination_type {select(bit, product, result, name)};
                }
            }
            return result;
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

}    // namespace nil::blueprint::r1cs

#endif    // CRYPTO3_BLUEPRINT_R1CS_CIRCUIT_BUILDER_HPP
