//---------------------------------------------------------------------------//
// Copyright (c) 2020-2022 Mikhail Komarov <nemo@nil.foundation>
// Copyright (c) 2020-2022 Nikita Kaskov <nbering@nil.foundation>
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

#ifndef CRYPTO3_BLUEPRINT_COMPONENT_HPP
#define CRYPTO3_BLUEPRINT_COMPONENT_HPP

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <memory>
#include <stdexcept>
#include <string>

#include <nil/crypto3/zk/snark/arithmetization/plonk/constraint_system.hpp>
#include <nil/blueprint/manifest.hpp>
#include <nil/blueprint/assert.hpp>

namespace nil {
    namespace blueprint {
        template<typename ArithmetizationType, std::size_t... BlueprintParams>
        class blueprint;

        namespace witness_layout {
            // A fixed component uses the same witness columns in every enclosing circuit.
            template<std::size_t Columns>
            struct fixed {
                static_assert(Columns > 0);
                static constexpr bool is_fixed = true;
                static constexpr std::size_t witness_columns = Columns;
            };

            // A flexible component packs its cells into the columns supplied by the caller.
            struct flexible {
                static constexpr bool is_fixed = false;
            };

            // Use the same width for static sizing, column mapping and nested components.
            template<typename Layout>
            constexpr std::size_t columns(std::size_t available) {
                if constexpr (Layout::is_fixed) {
                    if (available < Layout::witness_columns) {
                        throw std::invalid_argument("Insufficient witness columns for the fixed layout");
                    }
                    return Layout::witness_columns;
                }
                return available;
            }

            template<typename Layout>
            plonk_component_manifest manifest(std::size_t minimum, std::size_t end, std::size_t step = 1,
                                              bool constants = false) {
                if constexpr (Layout::is_fixed) {
                    if (Layout::witness_columns < minimum) {
                        throw std::invalid_argument("Fixed layout is too narrow for this component");
                    }
                    return {std::make_shared<manifest_single_value_param>(Layout::witness_columns), constants};
                }
                return {std::make_shared<manifest_range_param>(minimum, end, step), constants};
            }
        }    // namespace witness_layout

        namespace components {
            template<typename ArithmetizationType>
            class component { };

            template<typename BlueprintFieldType>
            class plonk_component : public component<crypto3::zk::snark::plonk_constraint_system<BlueprintFieldType>> {
            public:
                using manifest_type = nil::blueprint::plonk_component_manifest;
                using witness_container_type = std::vector<std::uint32_t>;
                using constant_container_type = std::vector<std::uint32_t>;
                using public_input_container_type = std::vector<std::uint32_t>;

                witness_container_type _W;
                constant_container_type _C;
                public_input_container_type _PI;

                using var = crypto3::zk::snark::plonk_variable<typename BlueprintFieldType::value_type>;

                /**
                 * Get Witness column global index by its internal index.
                 *
                 * @param[in] internal witness signed index. For -1, last witness assumed.
                 */
                typename witness_container_type::value_type W(std::int32_t index) const {
                    return _W[(_W.size() + index) % _W.size()];
                }

                /**
                 * Get Constant column global index by its internal index.
                 *
                 * @param[in] internal constant signed index. For -1, last constant assumed.
                 */
                typename constant_container_type::value_type C(std::int32_t index) const {
                    return _C[(_C.size() + index) % _C.size()];
                }

                /**
                 * Get Public Input column global index by its internal index.
                 *
                 * @param[in] internal public input signed index. For -1, last public input assumed.
                 */
                typename public_input_container_type::value_type PI(std::int32_t index) const {
                    return _PI[(_PI.size() + index) % _PI.size()];
                }

                /**
                 * Constructor from arbitrary container types.
                 *
                 * @tparam WitnessContainerType Input Witness Container Type
                 * @tparam ConstantContainerType Input Constant Container Type
                 * @tparam PublicInputContainerType Input PublicInput Container Type
                 * @param[in] witness Container with witness columns global indices.
                 * @param[in] constant Container with constant columns global indices.
                 * @param[in] public_input Container with public input columns global indices.
                 */
                template<typename WitnessContainerType,
                         typename ConstantContainerType = std::initializer_list<std::uint32_t>,
                         typename PublicInputContainerType = std::initializer_list<std::uint32_t>,
                         typename Layout = witness_layout::flexible>
                plonk_component(WitnessContainerType witness, ConstantContainerType constant,
                                PublicInputContainerType public_input, const manifest_type &manifest, Layout = {}) {
                    _W.resize(witness_layout::columns<Layout>(witness.size()));
                    _C.resize(constant.size());
                    _PI.resize(public_input.size());
                    std::copy_n(std::make_move_iterator(witness.begin()), _W.size(), _W.begin());
                    std::copy_n(std::make_move_iterator(constant.begin()), constant.size(), _C.begin());
                    std::copy_n(std::make_move_iterator(public_input.begin()), public_input.size(), _PI.begin());

                    BLUEPRINT_RELEASE_ASSERT(manifest.check_manifest(*this));
                }

                std::size_t witness_amount() const {
                    return _W.size();
                }

                std::size_t constant_amount() const {
                    return _C.size();
                }

                std::size_t public_input_amount() const {
                    return _PI.size();
                }
            };
        }    // namespace components
    }    // namespace blueprint
}    // namespace nil

#endif    // CRYPTO3_BLUEPRINT_COMPONENT_HPP
