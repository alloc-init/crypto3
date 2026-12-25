#pragma once

#include <stdexcept>
#include <nil/blueprint/zkevm_bbf/opcodes/one_row.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/opcodes/abstract_opcode.hpp>

namespace nil {
    namespace blueprint {
        namespace bbf {
            namespace zkevm_big_field {
                // The original packed layout retains its selector positions. The authenticated
                // profile selects the limb layout and supplies its frame table end to end.
                template<typename Field, GenerationStage Stage>
                class reserved_call_frame : public generic_component<Field, Stage> {
                    using base = generic_component<Field, Stage>;

                public:
                    reserved_call_frame(typename base::context_type &ctx,
                                        const opcode_input_type<Field, Stage> &state) : base(ctx, false) {
                        if constexpr (Stage == GenerationStage::assignment)
                            throw std::invalid_argument(
                                "Nested call frames require the authenticated call-frame table");
                        else
                            // CALL and both frame boundary opcodes have nonzero numbers.
                            this->constrain(state.opcode(0), "Reserved nested call frame selector");
                    }
                };
            }
        }
    }
} // namespace nil::blueprint::bbf::zkevm_big_field
