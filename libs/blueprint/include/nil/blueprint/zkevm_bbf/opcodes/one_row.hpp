//---------------------------------------------------------------------------//
// Copyright (c) 2024 Elena Tatuzova   <e.tatuzova@nil.foundation>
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

#include <nil/blueprint/zkevm_bbf/opcodes/abstract_opcode.hpp>
#include <nil/blueprint/zkevm_bbf/types/opcode_enum.hpp>
#include <nil/blueprint/zkevm_bbf/types/rw_operation_type.hpp>

namespace nil::blueprint::bbf::zkevm_common {
    template<typename FieldType, GenerationStage Stage, typename StateView>
    class pop_component : generic_component<FieldType, Stage> {
        using base = generic_component<FieldType, Stage>;

    public:
        using typename base::TYPE;

        pop_component(typename base::context_type &context, const opcode_input_type<Stage, StateView> &state) :
            base(context, false) {
            if constexpr (Stage == GenerationStage::constraints) {
                this->constrain(state.pc_next() - state.pc(0) - 1);
                this->constrain(state.gas(0) - state.gas_next() - 2);
                this->constrain(state.stack_size(0) - state.stack_size_next() - 1);
                this->constrain(state.memory_size(0) - state.memory_size_next());
                this->constrain(state.rw_counter_next() - state.rw_counter(0));
            }
        }
    };

    template<typename FieldType, GenerationStage Stage, typename StateView>
    class start_block_component : generic_component<FieldType, Stage> {
        using base = generic_component<FieldType, Stage>;

    public:
        using typename base::TYPE;

        start_block_component(typename base::context_type &context, const opcode_input_type<Stage, StateView> &state) :
            base(context, false) {
            if constexpr (Stage == GenerationStage::constraints) {
                this->constrain(state.pc(0));
                this->constrain(state.gas(0));
                this->constrain(state.stack_size(0));
                this->constrain(state.memory_size(0));
                this->constrain(state.rw_counter_next() - state.rw_counter(0) - call_context_readonly_field_amount);
                this->constrain(state.rw_counter(0) - state.call_id(0));
                this->constrain((state.opcode_next() - TYPE(opcode_to_number(zkevm_opcode::start_transaction))) *
                                (state.opcode_next() - TYPE(opcode_to_number(zkevm_opcode::end_block))));
            }
        }
    };

    template<typename FieldType, GenerationStage Stage, typename StateView>
    class end_transaction_component : generic_component<FieldType, Stage> {
        using base = generic_component<FieldType, Stage>;

    public:
        using typename base::TYPE;

        end_transaction_component(typename base::context_type &context,
                                  const opcode_input_type<Stage, StateView> &state) : base(context, false) {
            if constexpr (Stage == GenerationStage::constraints) {
                this->constrain((state.opcode_next() - TYPE(opcode_to_number(zkevm_opcode::start_transaction))) *
                                (state.opcode_next() - TYPE(opcode_to_number(zkevm_opcode::end_block))));
            }
        }
    };

    template<typename Interface, template<typename, GenerationStage> class Component, std::size_t Rows>
    class component_opcode : public Interface {
        using field_type = typename Interface::field_type;
        using state_view = typename Interface::state_view;

    public:
        std::size_t rows_amount() override {
            return Rows;
        }

        void fill_context(typename generic_component<field_type, GenerationStage::assignment>::context_type &context,
                          const zkevm_state &state) override {
            Component<field_type, GenerationStage::assignment> component(context, state);
        }
        void fill_context(typename generic_component<field_type, GenerationStage::constraints>::context_type &context,
                          const state_view &state) override {
            Component<field_type, GenerationStage::constraints> component(context, state);
        }
    };

    template<typename Interface, template<typename, GenerationStage> class Component, std::size_t Rows, typename Mode>
    class mode_component_opcode : public Interface {
        using field_type = typename Interface::field_type;
        using state_view = typename Interface::state_view;
        Mode mode;

    public:
        mode_component_opcode(Mode mode) : mode(mode) {
        }
        std::size_t rows_amount() override {
            return Rows;
        }

        void fill_context(typename generic_component<field_type, GenerationStage::assignment>::context_type &context,
                          const zkevm_state &state) override {
            Component<field_type, GenerationStage::assignment> component(context, state, mode);
        }
        void fill_context(typename generic_component<field_type, GenerationStage::constraints>::context_type &context,
                          const state_view &state) override {
            Component<field_type, GenerationStage::constraints> component(context, state, mode);
        }
    };

    template<typename Interface, template<typename, GenerationStage> class Component>
    using one_row_opcode = component_opcode<Interface, Component, 1>;

    template<typename Interface>
    class padding_opcode : public Interface {
        using field_type = typename Interface::field_type;

    public:
        std::size_t rows_amount() override {
            return 1;
        }
        void fill_context(typename generic_component<field_type, GenerationStage::assignment>::context_type &,
                          const zkevm_state &) override {
        }
        void fill_context(typename generic_component<field_type, GenerationStage::constraints>::context_type &,
                          const typename Interface::state_view &) override {
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_common
