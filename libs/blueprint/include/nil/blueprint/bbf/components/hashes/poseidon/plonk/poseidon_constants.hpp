//---------------------------------------------------------------------------//
// Copyright (c) 2021 Mikhail Komarov <nemo@nil.foundation>
// Copyright (c) 2021 Nikita Kaskov <nbering@nil.foundation>
// Copyright (c) 2022 Alisa Cherniaeva <a.cherniaeva@nil.foundation>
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

#ifndef CRYPTO3_BBF_PLONK_DETAIL_POSEIDON_CONSTANTS_HPP
#define CRYPTO3_BBF_PLONK_DETAIL_POSEIDON_CONSTANTS_HPP

#include <cstddef>
#include <type_traits>
#include <nil/blueprint/components/hashes/poseidon/plonk/poseidon_constants.hpp>
#include <nil/crypto3/hash/detail/poseidon1/poseidon1_constants_data.hpp>
#include <nil/crypto3/hash/detail/poseidon1/poseidon1_policy.hpp>

namespace nil {
    namespace blueprint {
        namespace bbf {
            namespace components {
                namespace detail {
                    // The original Pasta components add their constants after the linear layer.
                    template<typename Field>
                    struct pasta_poseidon_policy {
                        using field_type = Field;
                        static constexpr std::size_t state_words = 3;
                        static constexpr std::size_t full_rounds = 55;
                        static constexpr std::size_t part_rounds = 0;
                        static constexpr std::size_t sbox_power = 7;

                        using constants = ::nil::blueprint::components::detail::poseidon_constants<Field, state_words,
                            full_rounds>;
                    };

                    template<typename Field>
                    using default_poseidon_policy =
                    std::conditional_t<std::is_same_v<Field, crypto3::algebra::fields::pallas_base_field> ||
                                       std::is_same_v<Field, crypto3::algebra::fields::vesta_base_field>,
                        pasta_poseidon_policy<Field>, crypto3::hashes::detail::poseidon1_policy<Field, 128, 2>>;
                }
            }
        }
    }
} // namespace nil::blueprint::bbf::components::detail

#endif    // CRYPTO3_BBF_PLONK_DETAIL_POSEIDON_CONSTANTS_HPP
