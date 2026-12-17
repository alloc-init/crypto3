//---------------------------------------------------------------------------//
// Copyright (c) 2026 Alloc Init Labs Inc.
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

#define BOOST_TEST_MODULE private_scalar_buffers_test

#include <boost/test/unit_test.hpp>
#include <boost/range/join.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstring>
#include <memory>
#include <ranges>
#include <stdexcept>
#include <utility>
#include <vector>

#include <nil/crypto3/algebra/detail/cleansing_allocator.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/bls12.hpp>
#include <nil/crypto3/zk/snark/reductions/r1cs_to_qap.hpp>

namespace {
    using namespace nil::crypto3;
    using field_type = algebra::fields::bls12_scalar_field<381>;
    using base_field_type = algebra::fields::bls12_base_field<381>;
    using value_type = field_type::value_type;
    using witness_type = zk::snark::qap_witness<field_type>;

    // Inspect bytes before returning storage to the allocator, including capacity that
    // was never populated with live elements.
    template<typename T>
    struct observed_storage {
        using value_type = T;
        static inline std::size_t released = 0;
        static inline std::size_t uncleared = 0;

        T *allocate(std::size_t n) {
            T *data = std::allocator<T> {}.allocate(n);
            std::memset(static_cast<void *>(data), 0xa5, n * sizeof(T));
            return data;
        }

        void deallocate(T *data, std::size_t n) noexcept {
            ++released;
            const auto *bytes = reinterpret_cast<const unsigned char *>(data);
            if (std::any_of(bytes, bytes + n * sizeof(T), [](auto byte) { return byte != 0; })) {
                ++uncleared;
            }
            std::allocator<T> {}.deallocate(data, n);
        }
    };

    template<typename T>
    using observed_allocator = algebra::detail::cleansing_allocator<T, observed_storage>;

    struct throwing_field {
        struct value_type {
            int value = 0;
            value_type() = default;
            explicit value_type(int n) : value(n) {
            }
            value_type(const value_type &other) : value(other.value) {
                if (value == 13) {
                    throw std::runtime_error("injected copy failure");
                }
            }
            value_type &operator=(const value_type &) = default;
        };
    };

    template<typename Field>
    void check_domain(std::size_t size, bool has_scratch) {
        using scalar = typename Field::value_type;
        using allocator = observed_allocator<scalar>;
        using storage = observed_storage<scalar>;
        const auto domain = math::detail::make_radix2_domain<Field, scalar, allocator>(size);
        BOOST_REQUIRE(domain);
        BOOST_REQUIRE_EQUAL(domain->m, size);
        std::vector<scalar, allocator> coefficients(size, scalar(7));
        const auto before = storage::released;
        domain->fft(coefficients);
        domain->inverse_fft(coefficients);
        BOOST_CHECK_EQUAL(storage::released > before, has_scratch);
        BOOST_CHECK_EQUAL(storage::uncleared, 0u);
        BOOST_CHECK(std::ranges::all_of(coefficients, [](const auto &x) { return x == scalar(7); }));

        using variable = math::linear_variable<Field>;
        zk::snark::r1cs_constraint_system<Field> circuit;
        circuit.primary_input_size = 1;
        circuit.auxiliary_input_size = 2;
        circuit.add_constraint({variable(2), variable(2), variable(3)});
        circuit.add_constraint({variable(3), variable(2), variable(1)});
        while (circuit.num_constraints() + circuit.num_inputs() + 1 < size) {
            circuit.add_constraint({variable(0), variable(3), variable(3)});
        }
        using reduction = zk::snark::reductions::r1cs_to_qap<Field>;
        const auto instance = reduction::instance_map_with_evaluation(circuit, scalar(11));
        const std::vector<scalar> primary {8};
        const std::vector<scalar> auxiliary {2, 4};
        for (const auto &d : {scalar(0), scalar(3)}) {
            const auto witness = reduction::witness_map(circuit, primary, auxiliary, d, d, d);
            BOOST_CHECK_EQUAL(witness.degree, size);
            BOOST_CHECK(instance.is_satisfied(witness));
            BOOST_CHECK(std::ranges::equal(witness.coefficients_for_ABCs, std::array<scalar, 3> {8, 2, 4}));
            BOOST_CHECK(witness.coefficients_for_H == reduction::witness_map_h(circuit, primary, auxiliary, d, d, d));
        }
        BOOST_CHECK(primary == std::vector<scalar> {8});
        BOOST_CHECK(auxiliary == (std::vector<scalar> {2, 4}));
    }
}    // namespace

BOOST_AUTO_TEST_CASE(clears_full_allocations_on_reallocation_and_destruction) {
    using buffer = std::vector<value_type, observed_allocator<value_type>>;
    using storage = observed_storage<value_type>;
    const auto before = storage::released;
    {
        buffer values;
        values.reserve(8);
        values.emplace_back(17);
        values.reserve(values.capacity() + 1);
        BOOST_CHECK_EQUAL(storage::released, before + 1);
        BOOST_CHECK(values.front() == value_type(17));
        buffer other {3, 4};
        const auto *address = values.data();
        other = std::move(values);
        BOOST_CHECK(other.data() == address);
    }
    BOOST_CHECK_EQUAL(storage::released, before + 3);
    BOOST_CHECK_EQUAL(storage::uncleared, 0u);
}

BOOST_AUTO_TEST_CASE(clears_partial_construction_and_unwinds_transferred_storage) {
    using scalar = throwing_field::value_type;
    using buffer = std::vector<scalar, observed_allocator<scalar>>;
    const std::array inputs {scalar(7), scalar(13)};
    const auto before = observed_storage<scalar>::released;
    BOOST_CHECK_THROW(buffer(inputs.begin(), inputs.end()), std::runtime_error);
    BOOST_CHECK_EQUAL(observed_storage<scalar>::released, before + 1);
    BOOST_CHECK_EQUAL(observed_storage<scalar>::uncleared, 0u);

    std::vector<scalar> assignment;
    assignment.emplace_back(13);
    std::vector<scalar> h(4, scalar(11));
    h.resize(2);
    const scalar zero;
    using witness = nil::crypto3::zk::snark::qap_witness<throwing_field>;
    BOOST_CHECK_THROW(witness(1, 1, 1, zero, zero, zero, assignment, std::move(h)), std::runtime_error);
    BOOST_CHECK_EQUAL(h.capacity(), 0u);
    BOOST_CHECK_EQUAL(assignment.front().value, 13);

    h.assign(4, scalar(11));
    h.resize(2);
    BOOST_CHECK_THROW(witness(1, 1, 1, scalar(13), zero, zero, assignment, std::move(h)), std::runtime_error);
    BOOST_CHECK_EQUAL(h.capacity(), 0u);

    assignment.front().value = 7;
    h.emplace_back(13);
    BOOST_CHECK_THROW(witness(1, 1, 1, zero, zero, zero, assignment, std::move(h)), std::runtime_error);
    BOOST_CHECK_EQUAL(h.capacity(), 0u);
    BOOST_CHECK_EQUAL(assignment.front().value, 7);
}

BOOST_AUTO_TEST_CASE(witness_owns_coefficients_and_preserves_borrowed_inputs) {
    const auto &zero = value_type::zero();
    const std::vector<value_type> abc {3, 5};
    std::vector<value_type> h {7, 11, 13};
    const witness_type original(2, 2, 1, zero, zero, zero, abc, h);
    BOOST_CHECK(original.coefficients_for_ABCs.data() != abc.data());
    BOOST_CHECK(original.coefficients_for_H.data() != h.data());
    BOOST_CHECK(std::ranges::equal(h, original.coefficients_for_H));

    witness_type copy(2, 2, 1, zero, zero, zero, original.coefficients_for_ABCs, original.coefficients_for_H);
    const auto *owned = copy.coefficients_for_H.data();
    witness_type moved(2, 2, 1, zero, zero, zero, std::move(copy.coefficients_for_ABCs),
                       std::move(copy.coefficients_for_H));
    BOOST_CHECK(moved.coefficients_for_H.data() == owned);
    BOOST_CHECK(moved.coefficients_for_H == original.coefficients_for_H);
    const witness_type transferred(2, 2, 1, zero, zero, zero, abc, std::move(h));
    BOOST_CHECK_EQUAL(h.capacity(), 0u);
    BOOST_CHECK(transferred.coefficients_for_H == original.coefficients_for_H);
    BOOST_CHECK(std::ranges::equal(abc, original.coefficients_for_ABCs));
    witness_type assigned(1, 1, 1, zero, zero, zero, {1}, {2, 3});
    assigned = original;
    BOOST_CHECK(assigned.coefficients_for_ABCs == original.coefficients_for_ABCs);
    assigned = std::move(moved);
    BOOST_CHECK(assigned.coefficients_for_H.data() == owned);
}

BOOST_AUTO_TEST_CASE(wipes_radix2_scratch_and_preserves_qap_evaluations) {
    check_domain<field_type>(4, false);
    check_domain<field_type>(6, true);
    // The BLS12-381 base field has two-adicity one, so four points require the extended domain.
    check_domain<base_field_type>(4, true);
}

BOOST_AUTO_TEST_CASE(preserves_sequence_domain_interpolation_failure) {
    using namespace nil::crypto3;
    using scalar = base_field_type::value_type;
    using variable = math::linear_variable<base_field_type>;
    using reduction = zk::snark::reductions::r1cs_to_qap<base_field_type>;
    // Six points require a sequence domain. Its interpolation multiplies polynomials
    // using a power-of-two root of unity unavailable in this field.
    const auto domain = math::make_evaluation_domain<base_field_type>(6);
    BOOST_REQUIRE(domain);
    std::vector<scalar> evaluations(6, scalar(1));
    BOOST_CHECK_THROW(domain->inverse_fft(evaluations), std::invalid_argument);
    zk::snark::r1cs_constraint_system<base_field_type> circuit;
    circuit.primary_input_size = 1;
    for (int i = 0; i < 4; ++i) {
        circuit.add_constraint({variable(0), variable(1), variable(1)});
    }
    BOOST_CHECK_THROW(reduction::witness_map(circuit, {2}, {}, 0, 0, 0), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(mixed_addition_borrows_stable_scalars_and_owns_generated_values) {
    using namespace nil::crypto3::algebra;
    using method = policies::multiexp_method_BDLO12;
    const std::array constant {value_type::one()};
    const std::vector<value_type> primary {3};
    const std::vector<value_type> auxiliary {7};
    const auto assignment = boost::join(primary, auxiliary);
    const auto padded = boost::join(constant, assignment);
    nil::crypto3::algebra::detail::mixed_addition_scalars<method, decltype(padded.begin())> selected;
    selected.append(*(padded.begin() + 2));
    BOOST_CHECK(&selected.view()[0] == auxiliary.data());

    auto generated = primary | std::views::transform([](const auto &x) { return x.squared(); });
    nil::crypto3::algebra::detail::mixed_addition_scalars<method, decltype(generated.begin())> values;
    values.append(*generated.begin());
    BOOST_CHECK(values.view()[0] == value_type(9));
}
