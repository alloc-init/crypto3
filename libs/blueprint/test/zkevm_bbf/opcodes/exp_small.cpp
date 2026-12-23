#define BOOST_TEST_MODULE blueprint_zkevm_small_field_exp

#include <algorithm>
#include <array>
#include <limits>
#include <numeric>

#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/fields/arithmetic_params/babybear.hpp>
#include <nil/crypto3/algebra/fields/babybear/base_field.hpp>
#include <nil/blueprint/bbf/circuit_builder.hpp>
#include <nil/blueprint/zkevm_bbf/input_generators/basic_input_generator.hpp>
#include <nil/blueprint/zkevm_bbf/loaders/opcode_tester.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/circuits/zkevm.hpp>

#include "../circuit_test_fixture.hpp"

namespace {
    using namespace nil::blueprint;
    using namespace nil::blueprint::bbf;
    using exp_field = nil::crypto3::algebra::fields::babybear;
    using Exp = zkevm_small_field::exponentiation<exp_field, GenerationStage::assignment>;
    using EVM = zkevm_small_field::zkevm_with_authenticated_bytecode<exp_field, GenerationStage::assignment>;

    struct exponentiation_case {
        Exp::input_type inputs;
        std::array<zkevm_word_type, 3> expected;
    };

    template<typename FieldType, GenerationStage stage>
    class exponentiation_test {
        using Base = generic_component<FieldType, stage>;
        using Producer = zkevm_small_field::exponentiation<FieldType, stage>;
        using context_type = typename Base::context_type;
        static constexpr std::size_t query_columns = 3 * 16;

    public:
        using table_params = typename Base::table_params;
        using TYPE = typename Base::TYPE;
        using input_type =
            std::conditional_t<stage == GenerationStage::assignment, exponentiation_case, std::nullptr_t>;

        static table_params get_minimal_requirements(std::size_t steps) {
            auto params = Producer::get_minimal_requirements(steps);
            params.witnesses += query_columns;
            params.rows = std::max(params.rows, std::size_t {3});
            return params;
        }

        static void allocate_public_inputs(context_type &, input_type &, std::size_t) {
        }

        exponentiation_test(context_type &context, const input_type &input, std::size_t steps) {
            const auto params = Producer::get_minimal_requirements(steps);
            std::vector<std::size_t> producer_columns(params.witnesses);
            std::iota(producer_columns.begin(), producer_columns.end(), 0);
            auto producer_context = context.subcontext(producer_columns, 0, params.rows);
            typename Producer::input_type operands {};
            if constexpr (stage == GenerationStage::assignment) {
                operands = input.inputs;
            }
            Producer exponentiation(producer_context, operands, steps);

            for (std::size_t row = 0; row < 3; ++row) {
                std::vector<TYPE> lookup {TYPE(1)};
                std::array<zkevm_word_type, 3> words {};
                if constexpr (stage == GenerationStage::assignment) {
                    words = {input.inputs.at(row).first, input.inputs.at(row).second, input.expected[row]};
                }
                for (const auto &word : words) {
                    for (auto limb : zkevm_word_to_field_element<FieldType>(word)) {
                        TYPE cell = limb;
                        context.allocate(cell, params.witnesses + lookup.size() - 1, row, column_type::witness);
                        lookup.push_back(cell);
                    }
                }
                context.lookup(lookup, "zkevm_exp_small");
            }
        }
    };
}    // namespace

BOOST_AUTO_TEST_CASE(exponentiation_uses_all_256_exponent_bits) {
    const zkevm_word_type all_ones = std::numeric_limits<zkevm_word_type>::max();
    exponentiation_case input {{{0, 0}, {2, 8}, {all_ones, all_ones}}, {1, 256, all_ones}};
    constexpr std::size_t steps = 1 + 4 + 256;
    circuit_builder<exp_field, exponentiation_test, std::size_t> builder(steps);
    auto [assignment, component, description] = builder.assign(input);
    BOOST_REQUIRE(builder.is_satisfied(assignment, {.thread_pool_size = 2}));

    input.expected[1] = 257;
    auto [forged, forged_component, forged_description] = builder.assign(input);
    BOOST_CHECK(!builder.is_satisfied(forged, {.thread_pool_size = 2}));
    input.inputs.emplace_back(1, 0);
    BOOST_CHECK_THROW(builder.assign(input), std::invalid_argument);
}

BOOST_FIXTURE_TEST_CASE(exp_uses_the_constrained_table_in_the_evm_trace, CircuitTestFixture) {
    zkevm_opcode_tester program;
    program.push_opcode(zkevm_opcode::PUSH2, 257u);
    program.push_opcode(zkevm_opcode::PUSH1, 3u);
    program.push_opcode(zkevm_opcode::EXP);
    program.push_opcode(zkevm_opcode::STOP);

    opcode_tester_block_loader loader(program);
    zkevm_basic_input_generator trace((abstract_block_loader *)&loader);
    BOOST_REQUIRE(trace.get_execution_status());

    EVM::input_type input {};
    input.rlc_challenge = 7;
    input.bytecodes = trace.bytecodes();
    input.rw_operations = trace.short_rw_operations();
    input.copy_events = trace.copy_events();
    input.zkevm_states = trace.zkevm_states();
    input.state_operations = trace.state_operations();
    input.timeline = trace.timeline();

    using arg = std::size_t;
    circuit_builder<exp_field, zkevm_small_field::zkevm_with_authenticated_bytecode, arg, arg, arg, arg, arg, arg, arg,
                    arg, arg, arg, arg>
        builder(40, 4, 3, 2, 4, 16, 24, 1, 2, 9, 40);
    auto [assignment, component, description] = builder.assign(input);
    BOOST_REQUIRE(builder.is_satisfied(assignment, {.thread_pool_size = 2}));
    if (generate_proof) {
        auto verify = [&]<class Extension>() {
            const proof_public_input<Extension> challenge {{7}}, changed {{8}};
            BOOST_CHECK(check_proof<Extension>(builder.get_circuit(), assignment, description,
                                               {{challenge, true}, {changed, false}}));
        };
        verify.template operator()<nil::crypto3::algebra::fields::babybear_fp4>();
        verify.template operator()<nil::crypto3::algebra::fields::babybear_fp8>();
    }
}
