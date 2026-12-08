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

#include <array>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <vector>

#include <boost/algorithm/hex.hpp>

#include <nil/crypto3/marshalling/algebra/types/curve_element.hpp>
#include <nil/crypto3/zk/snark/reductions/groth16_to_bqs/statement.hpp>
#include <nil/crypto3/zk/snark/systems/ppzksnark/r1cs_gg_ppzksnark/proof.hpp>

// Local Crypto3 BN254 Groth16 setup at b26518d485e957d00b23e28eb7bbd9efe2b21da0.
// Two independent native prover calls used the same key for s*s = y, with y = 9 and s = 3. The public
// points below use Crypto3 big-endian compression. Both proofs passed strong verification.
namespace groth16_square_fixture {
    using statement = nil::crypto3::zk::snark::reductions::r1cs_gg_ppzksnark_bqs_statement;
    using g1 = statement::g1_type;
    using g2 = statement::g2_type;
    using proof_type = nil::crypto3::zk::snark::r1cs_gg_ppzksnark_proof<statement::curve_type>;

    template<typename Group, std::size_t N>
    typename Group::value_type point(const char (&hex)[N]) {
        using codec = nil::crypto3::marshalling::types::
            curve_element<nil::marshalling::field_type<nil::marshalling::option::big_endian>, Group>;
        static_assert(N == 2 * codec::max_length() + 1);
        std::array<std::uint8_t, codec::max_length()> bytes;
        boost::algorithm::unhex(hex, hex + N - 1, bytes.begin());
        codec decoded;
        auto it = bytes.begin();
        if (decoded.read(it, bytes.size()) != nil::marshalling::status_type::success) {
            throw std::invalid_argument("invalid point in Groth16 square fixture");
        }
        return decoded.value();
    }

    inline statement::verification_key_type verification_key() {
        const auto alpha = point<g1>("2949f25aa39a3f2e5530b2910e5283d2c7b33da2676c6c8b600e211867882b3d");
        const auto beta = point<g2>(
            "1eabc8a51e0521731068dec37ae359d60904c04a1b0e3a0440722893d17b1238"
            "139380c0a557e16d9458bced93d9f463f9b45c752141cf06981db475e0c1cb1f");
        return {nil::crypto3::algebra::pair_reduced<statement::curve_type>(alpha, beta).value(),
                point<g2>("6f141af429c23b4948ec6acc082a2fee39295b87e5c3d2514e7242f02ebd99d1"
                          "2d4574fe7f3c2d1b1bcc268a28d5c100a7ef389fb8eb20020efd47310f56b870"),
                point<g2>("190faf534fa8b0ef40f32a2fb2071642598b82fb58a178b4ea53fca5ee89da73"
                          "036a9772c60b0d1644fbbba1c57cf2ced1ea9b12c10b312c0cda10f887f89e68"),
                {point<g1>("40985f2c68be1a48452e57af945d02fa7fabc8e0f591e320b86eee431b3d8f64"),
                 std::vector<g1::value_type> {
                     point<g1>("6a5a6a6ab3294b2c9ac00ae816ea1443966b096b8ff63d7c08d34ec459c96068")}}};
    }

    inline std::array<proof_type, 2> proofs() {
        return {proof_type {point<g1>("0fc288a90f55612519902ba3f8064ef7eb98c1092806bbe07bc0a8589ab47216"),
                            point<g2>("2cda247f94c39082bb1b931a9a6d37913a1d15bdc31e3ec14d7e20bf22907d04"
                                      "17b72ecf33df4d9632f41b2680d74da6251022dae1f38f40334059acb1550038"),
                            point<g1>("16b56c56763886b1a4a3d4d8ab3bd5051e7779a347eac94d40b51fc57e3f9dfa")},
                proof_type {point<g1>("142338da465f4edc3d9c3f01890add7ad815f2972380eb17f4ba1952f810ce48"),
                            point<g2>("5cf08a3d5350832e7aac77ecf570e990b2fb73c15ade57557d6c79c5e285bf54"
                                      "1ff20ac7068a6da191f280d8df0e29d766db25d89d8bf31b1e68c73c5db8dc3f"),
                            point<g1>("131dc2ce7e09e28861b6712d252d2f9a354fd28126aa1e37734c265936237438")}};
    }
}    // namespace groth16_square_fixture
