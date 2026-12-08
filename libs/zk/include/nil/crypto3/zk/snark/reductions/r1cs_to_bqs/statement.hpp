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

#pragma once

#include <cstddef>
#include <optional>

#include <nil/crypto3/algebra/algorithms/pair.hpp>
#include <nil/crypto3/algebra/curves/alt_bn128.hpp>
#include <nil/crypto3/algebra/curves/detail/scalar_mul.hpp>
#include <nil/crypto3/algebra/pairing/alt_bn128.hpp>
#include <nil/crypto3/zk/snark/systems/ppzksnark/r1cs_gg_ppzksnark/verification_key.hpp>

namespace nil::crypto3::zk::snark::reductions {

    /**
     * V = IC[0] + sum_i inputs[i] * IC[i+1], T = e(alpha,beta) * e(V,gamma).
     * The proof-dependent equation is e(A,B) * e(-C,delta) = T.
     */
    struct r1cs_gg_ppzksnark_bqs_statement {
        using curve_type = algebra::curves::alt_bn128_254;
        using verification_key_type = r1cs_gg_ppzksnark_verification_key<curve_type>;
        using primary_input_type = r1cs_primary_input<curve_type::scalar_field_type>;
        using g1_type = curve_type::g1_type<>;
        using g2_type = curve_type::g2_type<>;
        using gt_value_type = curve_type::gt_type::value_type;
        using pairing_policy_type = algebra::pairing::pairing_policy<curve_type>;

        enum class proof_point_policy { allow_identity, finite_only };

        g1_type::value_type accumulated_input;
        gt_value_type pairing_target;
        pairing_policy_type::g2_precomputed_type delta_precomp;
        proof_point_policy proof_points;

        /** Fold the public inputs and validate the native key before preparing any Miller lines. */
        static std::optional<r1cs_gg_ppzksnark_bqs_statement>
            prepare(const verification_key_type &key, const primary_input_type &inputs,
                    proof_point_policy proof_points = proof_point_policy::allow_identity) {
            const auto &ic = key.gamma_ABC_g1;
            const auto &bases = ic.rest;
            if (inputs.size() != ic.domain_size() || bases.indices.size() != bases.values.size() ||
                !ic.first.is_well_formed()) {
                return std::nullopt;
            }

            // BN254 G1 has cofactor one. A missing sparse entry contributes the identity.
            auto accumulated = ic.first;
            for (std::size_t i = 0; i < bases.indices.size(); ++i) {
                const auto index = bases.indices[i];
                if (index >= inputs.size() || (i != 0 && bases.indices[i - 1] >= index) ||
                    !bases.values[i].is_well_formed()) {
                    return std::nullopt;
                }
                accumulated += bases.values[i] * inputs[index];
            }

            const auto valid_g2 = [](const g2_type::value_type &point) {
                return point.is_well_formed() && algebra::curves::detail::subgroup_check(point);
            };
            if (!valid_g2(key.gamma_g2) || !valid_g2(key.delta_g2) ||
                !key.alpha_g1_beta_g2.pow(curve_type::scalar_field_type::modulus).is_one()) {
                return std::nullopt;
            }

            // A pairing with the identity contributes one and needs no Miller lines.
            auto target = key.alpha_g1_beta_g2;
            if (!accumulated.is_zero() && !key.gamma_g2.is_zero()) {
                const auto pairing = algebra::pair_reduced<curve_type>(accumulated, key.gamma_g2);
                if (!pairing) {
                    return std::nullopt;
                }
                target *= *pairing;
            }
            return r1cs_gg_ppzksnark_bqs_statement {accumulated, target,
                                                    algebra::precompute_g2<curve_type>(key.delta_g2), proof_points};
        }
    };

}    // namespace nil::crypto3::zk::snark::reductions
