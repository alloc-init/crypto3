#pragma once

#include <nil/blueprint/zkevm_bbf/babybear_execution_setup.hpp>
#include "rollback_profile.hpp"

namespace execution_key_test {
    namespace execution = nil::blueprint::bbf::babybear_execution;
    using execution::extension;
    using execution::field;
    using execution::hash;
    using execution::params;
    using execution::scheme;
    using preprocess = execution::preprocessor;
    using execution::prepare;
    using execution::protocol;
    constexpr std::string_view key_tag = "C3EXVK01", proof_tag = "C3EXPF01";
    constexpr std::array<std::string_view, 7> profile_names {
        "baseline", "authenticated", "static-paris", "static-nil", "call-paris", "call-nil", "limb-sstore-rollback"};

    template<class Callback>
    void with_circuit(const shape &s, Callback &&fn) {
        s.check();
        if (profile_names.at(s.profile) == "limb-sstore-rollback") {
            with_rollback_circuit<field, extension>(s, std::forward<Callback>(fn));
            return;
        }
        execution::setup_options opts;
        opts.execution_rows = s.execution_rows;
        opts.bytecode_rows = s.bytecode_rows;
        if (s.profile != 0)
            opts.code.emplace();
        std::optional<frame_selection> frame;
        if (s.profile >= 2) {
            frame = select_frame(profile_names.at(s.profile));
            opts.copy_events = 6;
            opts.rw8_instances = 1;
            opts.rw256_instances = 1;
            opts.exponentiations = 0;
            opts.state_rows = 96;
            opts.rw_rows = 256;
            opts.calls = {.frames = 1,
                          .copy_rows = 16,
                          .identity_calls = 1,
                          .identity_input_size = 1,
                          .static_calls = frame->rules,
                          .static_input_bytes = frame->fixture.result.arguments.size(),
                          .static_return_bytes = frame->fixture.result.copied.size(),
                          .direct_opcode = frame->opcode};
        }
        execution::with_circuit(opts, [&](auto &builder, auto public_inputs) {
            fn(
                builder,
                [&](size challenge) {
                    return frame ? frame_input<field, execution::input>(*frame, challenge) :
                                   stack_input<execution::input>(challenge);
                },
                [&](size challenge) {
                    execution::input statement {};
                    statement.rlc_challenge = challenge;
                    if (frame)
                        statement.static_result = frame->fixture.result.fields<field::value_type>();
                    return public_inputs(statement);
                });
        });
    }
}    // namespace execution_key_test
