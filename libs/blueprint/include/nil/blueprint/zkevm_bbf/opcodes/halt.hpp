#pragma once

#include <nil/blueprint/zkevm_bbf/opcodes/one_row.hpp>

namespace nil::blueprint::bbf::zkevm_common {
    template<typename Value>
    Value halt_destination(const Value &nested) {
        const Value transaction = opcode_to_number(zkevm_opcode::end_transaction);
        const Value call = opcode_to_number(zkevm_opcode::end_call);
        return transaction + nested * (call - transaction);
    }

    template<typename Context, typename State, typename Value>
    void finish_frame(Context &ctx, const State &state, std::size_t row, const Value &nested, const Value &stack,
                      const Value &memory) {
        ctx.constrain(state.opcode_next() - halt_destination(nested), "");
        ctx.constrain(state.call_id_next() - state.call_id(row), "");
        ctx.constrain(state.pc_next() - nested * state.pc(row), "");
        ctx.constrain(state.stack_size_next() - nested * stack, "");
        ctx.constrain(state.memory_size_next() - nested * memory, "");
    }

    template<typename Field, GenerationStage Stage>
    class frame_depth : public generic_component<Field, Stage> {
        using base = generic_component<Field, Stage>;

    public:
        using typename base::TYPE;
        TYPE depth, nested;
        template<typename Input>
        frame_depth(typename base::context_type &ctx, const Input &state) : base(ctx, false) {
            TYPE inverse;
            if constexpr (Stage == GenerationStage::assignment) {
                depth = TYPE(state.depth()) - 2;
                nested = !depth.is_zero();
                inverse = depth.is_zero() ? TYPE(0) : depth.inversed();
            }
            this->allocate(depth, 0, 0);
            this->allocate(inverse, 1, 0);
            this->allocate(nested, 2, 0);
            this->lookup(depth, "chunk_16_bits/full");
            this->constrain(depth * (1 - nested));
            this->constrain(depth * inverse - nested);
        }
    };

    template<typename Field, GenerationStage Stage, typename Layout>
    class frame_rollback : public generic_component<Field, Stage> {
        using base = generic_component<Field, Stage>;

    public:
        using typename base::TYPE;
        TYPE count;
        template<typename Input>
        frame_rollback(typename base::context_type &ctx, const Input &state, const TYPE &call, const TYPE &rw) :
            base(ctx, false) {
            constexpr std::size_t limb_base = 65536;
            TYPE low, high, inverse, enabled, last_low, last_high;
            if constexpr (Stage == GenerationStage::assignment) {
                const auto n = state.modified_items_amount();
                low = n % limb_base;
                high = n / limb_base;
                enabled = n != 0;
                inverse = n ? TYPE(n).inversed() : TYPE(0);
                const auto last = n ? state.rw_counter() + 1 + n : 0;
                last_low = last % limb_base;
                last_high = last / limb_base;
            }
            this->allocate(low, 0, 0);
            this->allocate(high, 1, 0);
            this->allocate(inverse, 2, 0);
            this->allocate(enabled, 3, 0);
            this->allocate(last_low, 4, 0);
            this->allocate(last_high, 5, 0);
            for (const auto &limb : {low, high, last_low, last_high})
                this->lookup(limb, "chunk_16_bits/full");
            this->lookup(TYPE(0x3fff) - high, "chunk_16_bits/full");
            this->lookup(TYPE(0x3fff) - last_high, "chunk_16_bits/full");
            count = low + limb_base * high;
            this->constrain(count * inverse - enabled);
            this->constrain(count * (1 - enabled));
            this->constrain(last_low + limb_base * last_high - enabled * (rw + 1 + count));
            this->lookup(Layout::state_header_lookup(call, state_call_context_fields::modified_items, high, low),
                         "zkevm_state_opcode");
            this->lookup(
                Layout::state_header_lookup(call, state_call_context_fields::end_call_rw_id, last_high, last_low),
                "zkevm_state_opcode");
        }
    };

    template<bool Reverted, typename Layout, typename Component, typename Value, typename Word>
    void return_metadata(Component &c, const Value &call, const Value &depth, const Word &length) {
        c.lookup(Layout::context_scalar(call, call_context_field::depth, depth + 2), Layout::table_name);
        c.lookup(Layout::context_scalar(call, call_context_field::call_status, Value(!Reverted)), Layout::table_name);
        c.lookup(Layout::context_row(call, call_context_field::returndata_size, length), Layout::table_name);
        c.lookup(Layout::state_header_lookup(call, state_call_context_fields::is_reverted, Value(0), Value(Reverted)),
                 "zkevm_state_opcode");
    }

    template<typename Field, GenerationStage Stage, typename Layout>
    class stop_component : public generic_component<Field, Stage> {
        using base = generic_component<Field, Stage>;
        using typename base::TYPE;

    public:
        stop_component(typename base::context_type &ctx,
                       const opcode_input_type<Stage, typename Layout::state_view> &state) : base(ctx, false) {
            TYPE size, explicit_stop, past_end;
            if constexpr (Stage == GenerationStage::assignment) {
                size = state.bytecode_size();
                explicit_stop = state.pc() < state.bytecode_size();
                past_end = state.pc() < state.bytecode_size() ? 0 : state.pc() - state.bytecode_size();
            }
            this->allocate(size, 32, 0);
            this->allocate(explicit_stop, 33, 0);
            this->allocate(past_end, 34, 0);
            auto depth_context = ctx.subcontext({35, 36, 37}, 0, 1);
            const frame_depth<Field, Stage> frame(depth_context, state);
            this->constrain(explicit_stop * (explicit_stop - 1));
            this->constrain(explicit_stop * past_end);
            Layout::bound_stop_pc(*this, state, size, past_end);
            if constexpr (Stage == GenerationStage::constraints) {
                const TYPE pc = state.pc(0), call = state.call_id(0);
                this->constrain((1 - explicit_stop) * (pc - size - past_end));
                Layout::stop_bytecode(*this, state, size, explicit_stop);
                this->lookup(Layout::context_scalar(call, call_context_field::depth, frame.depth + 2),
                             Layout::table_name);
                this->lookup(Layout::context_scalar(call, call_context_field::call_status, TYPE(1)),
                             Layout::table_name);
                this->lookup(Layout::context_scalar(call, call_context_field::returndata_size, TYPE(0)),
                             Layout::table_name);
                finish_frame(ctx, state, 0, frame.nested, state.stack_size(0), state.memory_size(0));
                Layout::preserve_code(*this, state);
                this->constrain(state.gas_next() - state.gas(0));
                this->constrain(state.rw_counter_next() - state.rw_counter(0));
            }
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_common
