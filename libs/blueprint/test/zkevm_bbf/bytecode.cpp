//---------------------------------------------------------------------------//
// Copyright (c) 2024 Elena Tatuzova <e.tatuzova@nil.foundation>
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

#define BOOST_TEST_MODULE blueprint_plonk_bytecode_test

#include <algorithm>

#include <boost/test/unit_test.hpp>

#include <nil/crypto3/algebra/curves/alt_bn128.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/alt_bn128.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/babybear.hpp>
#include <nil/crypto3/algebra/fields/babybear/base_field.hpp>
#include <nil/crypto3/algebra/random_element.hpp>

#include <nil/crypto3/hash/algorithm/hash.hpp>
#include <nil/crypto3/hash/sha2.hpp>
#include <nil/crypto3/hash/keccak.hpp>

#include <nil/crypto3/zk/snark/arithmetization/plonk/params.hpp>

#include <nil/blueprint/blueprint/plonk/circuit.hpp>
#include <nil/blueprint/blueprint/plonk/assignment.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/circuits/bytecode.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/circuits/bytecode.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/circuits/bytecode_with_keccak.hpp>

#include "./circuit_test_fixture.hpp"

using namespace nil::crypto3;
using namespace nil::blueprint;
using namespace nil::blueprint::bbf;

std::string bytecode_for =
    "0x60806040523480156100195760008061001661001f565b50505b5061008d565b632a2a7adb598160e01b8152600481016020815285602082"
    "015260005b8681101561005a57808601518160408401015260208101905061003c565b506020828760640184336000905af158600e01573d60"
    "00803e3d6000fd5b3d6001141558600a015760016000f35b505050565b6103188061009c6000396000f3fe6080604052348015610019576000"
    "806100166100bb565b50505b50600436106100345760003560e01c806347b0b31c14610042575b60008061003f6100bb565b50505b61005c60"
    "0480360381019061005791906101a3565b610072565b60405161006991906101f7565b60405180910390f35b60006001905060005b82811015"
    "6100a457838261008f9190610212565b9150808061009c90610276565b91505061007b565b5080600081906100b2610129565b505050929150"
    "50565b632a2a7adb598160e01b8152600481016020815285602082015260005b868110156100f6578086015181604084010152602081019050"
    "6100d8565b506020828760640184336000905af158600e01573d6000803e3d6000fd5b3d6001141558600a015760016000f35b505050565b63"
    "22bd64c0598160e01b8152836004820152846024820152600081604483336000905af158600e01573d6000803e3d6000fd5b3d600114155860"
    "0a015760016000f35b60005b60408110156101895760008183015260208101905061016f565b505050565b60008135905061019d816102f856"
    "5b92915050565b600080604083850312156101bf576000806101bc6100bb565b50505b60006101cd8582860161018e565b92505060206101de"
    "8582860161018e565b9150509250929050565b6101f18161026c565b82525050565b600060208201905061020c60008301846101e8565b9291"
    "5050565b600061021d8261026c565b91506102288361026c565b9250817fffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    "ffffffffff0483118215151615610261576102606102bf565b5b828202905092915050565b6000819050919050565b60006102818261026c56"
    "5b91507fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff8214156102b4576102b36102bf565b5b6001820190"
    "50919050565b7f4e487b71000000000000000000000000000000000000000000000000000000006000526011600452602460006102f46100bb"
    "565b5050565b6103018161026c565b8114610315576000806103126100bb565b50505b5056";
std::string bytecode_addition =
    "0x60806040523480156100195760008061001661001f565b50505b5061008d565b632a2a7adb598160e01b8152600481016020815285602082"
    "015260005b8681101561005a57808601518160408401015260208101905061003c565b506020828760640184336000905af158600e01573d60"
    "00803e3d6000fd5b3d6001141558600a015760016000f35b505050565b6102b38061009c6000396000f3fe6080604052348015610019576000"
    "806100166100a3565b50505b50600436106100345760003560e01c8063f080118c14610042575b60008061003f6100a3565b50505b61005c60"
    "04803603810190610057919061018b565b610072565b60405161006991906101df565b60405180910390f35b6000818361008091906101fa56"
    "5b6000819061008c610111565b505050818361009b91906101fa565b905092915050565b632a2a7adb598160e01b8152600481016020815285"
    "602082015260005b868110156100de5780860151816040840101526020810190506100c0565b506020828760640184336000905af158600e01"
    "573d6000803e3d6000fd5b3d6001141558600a015760016000f35b505050565b6322bd64c0598160e01b815283600482015284602482015260"
    "0081604483336000905af158600e01573d6000803e3d6000fd5b3d6001141558600a015760016000f35b60005b604081101561017157600081"
    "830152602081019050610157565b505050565b60008135905061018581610293565b92915050565b600080604083850312156101a757600080"
    "6101a46100a3565b50505b60006101b585828601610176565b92505060206101c685828601610176565b9150509250929050565b6101d98161"
    "0250565b82525050565b60006020820190506101f460008301846101d0565b92915050565b600061020582610250565b915061021083610250"
    "565b9250827fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff038211156102455761024461025a565b5b8282"
    "01905092915050565b6000819050919050565b7f4e487b71000000000000000000000000000000000000000000000000000000006000526011"
    "6004526024600061028f6100a3565b5050565b61029c81610250565b81146102b0576000806102ad6100a3565b50505b5056";
std::string bytecode_mstore8 =
    "0x608060405234801561001057600080fd5b506004361061002b5760003560e01c8063ec66f8b914610030575b600080fd5b61003861004a56"
    "5b60405190815260200160405180910390f35b6040805160208082528183019092526000916060919060208201818036833701905050905060"
    "0160005461007e91906106b4565b60008190555060005460ff1660f81b816000815181106100a0576100a06106cd565b602001019060016001"
    "60f81b031916908160001a905350600860005461ff0016901c60f81b816001815181106100d8576100d86106cd565b60200101906001600160"
    "f81b031916908160001a905350601060005462ff000016901c60f81b81600281518110610111576101116106cd565b60200101906001600160"
    "f81b031916908160001a905350601860005463ff00000016901c60f81b8160038151811061014b5761014b6106cd565b602001019060016001"
    "60f81b031916908160001a905350602060005464ff0000000016901c60f81b81600481518110610186576101866106cd565b60200101906001"
    "600160f81b031916908160001a905350602860005465ff000000000016901c60f81b816005815181106101c2576101c26106cd565b60200101"
    "906001600160f81b031916908160001a905350603060005466ff00000000000016901c60f81b816006815181106101ff576101ff6106cd565b"
    "60200101906001600160f81b031916908160001a905350603860005467ff0000000000000016901c60f81b8160078151811061023d5761023d"
    "6106cd565b60200101906001600160f81b031916908160001a905350604060005468ff000000000000000016901c60f81b8160088151811061"
    "027c5761027c6106cd565b60200101906001600160f81b031916908160001a905350604860005469ff00000000000000000016901c60f81b81"
    "6009815181106102bc576102bc6106cd565b60200101906001600160f81b031916908160001a905350605060005460ff604c1b16901c60f81b"
    "81600a815181106102f6576102f66106cd565b60200101906001600160f81b031916908160001a905350605860005460ff60541b16901c60f8"
    "1b81600b81518110610330576103306106cd565b60200101906001600160f81b031916908160001a905350606060005460ff605c1b16901c60"
    "f81b81600c8151811061036a5761036a6106cd565b60200101906001600160f81b031916908160001a905350606860005460ff60641b16901c"
    "60f81b81600d815181106103a4576103a46106cd565b60200101906001600160f81b031916908160001a905350607060005460ff606c1b1690"
    "1c60f81b81600e815181106103de576103de6106cd565b60200101906001600160f81b031916908160001a905350607860005460ff60741b16"
    "901c60f81b81600f81518110610418576104186106cd565b60200101906001600160f81b031916908160001a90535080600081518110610442"
    "576104426106cd565b0160200151815160f89190911c925081906001908110610464576104646106cd565b01602001516104769060f81c8361"
    "06e3565b91508060028151811061048b5761048b6106cd565b016020015161049d9060f81c836106e3565b9150806003815181106104b25761"
    "04b26106cd565b01602001516104c49060f81c836106e3565b9150806004815181106104d9576104d96106cd565b01602001516104eb9060f8"
    "1c836106e3565b915080600581518110610500576105006106cd565b01602001516105129060f81c836106e3565b9150806006815181106105"
    "27576105276106cd565b01602001516105399060f81c836106e3565b91508060078151811061054e5761054e6106cd565b0160200151610560"
    "9060f81c836106e3565b915080600881518110610575576105756106cd565b01602001516105879060f81c836106e3565b9150806009815181"
    "1061059c5761059c6106cd565b01602001516105ae9060f81c836106e3565b915080600a815181106105c3576105c36106cd565b0160200151"
    "6105d59060f81c836106e3565b915080600b815181106105ea576105ea6106cd565b01602001516105fc9060f81c836106e3565b915080600c"
    "81518110610611576106116106cd565b01602001516106239060f81c836106e3565b915080600d81518110610638576106386106cd565b0160"
    "20015161064a9060f81c836106e3565b915080600e8151811061065f5761065f6106cd565b01602001516106719060f81c836106e3565b9150"
    "80600f81518110610686576106866106cd565b01602001516106989060f81c836106e3565b91505090565b634e487b7160e01b600052601160"
    "045260246000fd5b818103818111156106c7576106c761069e565b92915050565b634e487b7160e01b600052603260045260246000fd5b8082"
    "0281158282048414176106c7576106c761069e56fea2646970667358";

class zkEVMBytecodeTestFixture : public CircuitTestFixture {
public:
    template<typename FieldType, template<typename, GenerationStage> typename Component, typename... SizeArgs>
    void check_public_rlc_challenge(const zkevm_keccak_buffers &bytecodes, SizeArgs... sizes) {
        using BaseField = typename FieldType::small_subfield;
        typename Component<BaseField, GenerationStage::assignment>::input_type input;
        input.rlc_challenge = 7;
        input.bytecodes = bytecodes;
        input.keccak_buffers = bytecodes;

        circuit_builder<BaseField, Component, SizeArgs...> builder(sizes...);
        auto [assignment, component, description] = builder.assign(input);
        BOOST_REQUIRE(builder.is_satisfied(assignment));

        assignment.public_input(0, 0) = 8;
        BOOST_CHECK(!builder.is_satisfied(assignment));
    }

    template<typename FieldType>
    void test_big_zkevm_bytecode(const nil::blueprint::bbf::zkevm_keccak_buffers &bytecodes,
                                 const nil::blueprint::bbf::zkevm_keccak_buffers &keccak_buffers,
                                 std::size_t max_bytecode_size,
                                 std::size_t max_keccak_blocks,
                                 bool expected_result = true) {
        using SmallFieldType = typename FieldType::small_subfield;
        typename zkevm_big_field::bytecode<SmallFieldType, GenerationStage::assignment>::input_type
            bytecode_assignment_input;
        bytecode_assignment_input.rlc_challenge = 7;
        bytecode_assignment_input.bytecodes = bytecodes;
        bytecode_assignment_input.keccak_buffers = keccak_buffers;

        bool result =
            test_bbf_component<FieldType, zkevm_big_field::bytecode>("bytecode",
                                                                     {7},                          //  Public input
                                                                     bytecode_assignment_input,    //  Assignment input
                                                                     max_bytecode_size,            //  Sizes
                                                                     max_keccak_blocks    //  Keccak blocks amount
            );
        BOOST_CHECK((!check_satisfiability && !generate_proof) || result == expected_result);    // Max_rw, Max_mpt
    }

    template<typename FieldType>
    void test_small_zkevm_bytecode(const nil::blueprint::bbf::zkevm_keccak_buffers &bytecodes,
                                   const nil::blueprint::bbf::zkevm_keccak_buffers &keccak_buffers,
                                   std::size_t max_bytecode_size,
                                   std::size_t max_keccak_blocks,
                                   bool expected_result = true) {
        using SmallFieldType = typename FieldType::small_subfield;
        typename zkevm_small_field::bytecode<SmallFieldType, GenerationStage::assignment>::input_type
            bytecode_assignment_input;
        bytecode_assignment_input.rlc_challenge = 7;
        bytecode_assignment_input.bytecodes = bytecodes;
        bytecode_assignment_input.keccak_buffers = keccak_buffers;

        bool result = test_bbf_component<FieldType, zkevm_small_field::bytecode>(
            "bytecode-s",
            {7},                          //  Public input
            bytecode_assignment_input,    //  Assignment input
            max_bytecode_size,            //  Sizes
            max_keccak_blocks,            //  Keccak blocks amount
            5                             //  Max bytecodes amount
        );
        BOOST_CHECK((!check_satisfiability && !generate_proof) || result == expected_result);    // Max_rw, Max_mpt
    }
};

BOOST_GLOBAL_FIXTURE(zkEVMGlobalFixture);
BOOST_FIXTURE_TEST_SUITE(zkevm_bbf_bytecode, zkEVMBytecodeTestFixture)
using big_field_type = nil::crypto3::algebra::curves::alt_bn128_254::scalar_field_type;
using small_field_type = nil::crypto3::algebra::fields::babybear_fp4;

BOOST_AUTO_TEST_CASE(public_rlc_challenge) {
    if (!check_satisfiability) {
        return;
    }

    zkevm_keccak_buffers bytecodes;
    bytecodes.new_buffer(hex_string_to_bytes("0x604200"));
    check_public_rlc_challenge<big_field_type, zkevm_big_field::bytecode>(bytecodes, 32u, 2u);
    check_public_rlc_challenge<small_field_type, zkevm_small_field::bytecode>(bytecodes, 32u, 2u, 5u);
    check_public_rlc_challenge<big_field_type, zkevm_big_field::bytecode>({}, 32u, 2u);
    check_public_rlc_challenge<small_field_type, zkevm_small_field::bytecode>({}, 32u, 0u, 5u);
}

BOOST_AUTO_TEST_CASE(empty_contracts_and_truncated_push) {
    zkevm_keccak_buffers bytecodes;
    bytecodes.new_buffer(std::vector<std::uint8_t> {});
    bytecodes.new_buffer({0x62, 0xab, 0xcd});
    bytecodes.new_buffer(std::vector<std::uint8_t> {});
    bytecodes.new_buffer({0x00});
    // Four headers, four bytes and the final padding row.
    test_small_zkevm_bytecode<small_field_type>(bytecodes, bytecodes, 9, 4);
}

BOOST_AUTO_TEST_CASE(small_field_bytecode_capacity) {
    using field = small_field_type::small_subfield;
    using arg = std::size_t;
    circuit_builder<field, zkevm_small_field::bytecode, arg, arg, arg> builder(8, 3, 4);
    zkevm_small_field::bytecode<field, GenerationStage::assignment>::input_type input {};
    input.rlc_challenge = 7;
    input.bytecodes.new_buffer(std::vector<std::uint8_t>(7, 0));
    BOOST_CHECK_THROW(builder.assign(input), std::invalid_argument);

    input.bytecodes = {};
    for (std::size_t i = 0; i < 4; ++i) {
        input.bytecodes.new_buffer(std::vector<std::uint8_t> {});
    }
    BOOST_CHECK_THROW(builder.assign(input), std::invalid_argument);

    input.keccak_buffers = input.bytecodes;
    input.bytecodes = {};
    BOOST_CHECK_THROW(builder.assign(input), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(witness_keccak_table_uses_one_row_per_message) {
    zkevm_keccak_buffers bytecodes;
    bytecodes.new_buffer(std::vector<std::uint8_t>(136, 0));
    test_small_zkevm_bytecode<small_field_type>(bytecodes, bytecodes, 140, 1);
}

BOOST_AUTO_TEST_CASE(keccak_bytecode_proof_checks_public_challenge) {
    using field_type = small_field_type::small_subfield;
    zkevm_small_field::bytecode_with_keccak<field_type, GenerationStage::assignment>::input_type input;
    input.rlc_challenge = 7;
    input.bytecodes.new_buffer({0x60, 0x42, 0x00});
    input.keccak_buffers = input.bytecodes;
    circuit_builder<field_type, zkevm_small_field::bytecode_with_keccak, std::size_t, std::size_t, std::size_t> builder(
        32, 1, 3);
    auto [assignment, component, description] = builder.assign(input);
    if (check_satisfiability) {
        BOOST_REQUIRE(builder.is_satisfied(assignment));
    }

    const proof_public_input<small_field_type> expected_challenge {{7}};
    const proof_public_input<small_field_type> wrong_challenge {{8}};
    const proof_public_input<small_field_type> omitted_challenge;
    BOOST_CHECK(check_proof<small_field_type>(
        builder.get_circuit(), assignment, description,
        {{expected_challenge, true}, {wrong_challenge, false}, {omitted_challenge, false}}));
}

BOOST_AUTO_TEST_CASE(legacy_bytecode_parses_the_full_buffer) {
    zkevm_keccak_buffers bytecodes;
    // The length-shaped footer follows a STOP. The suffix contains an undefined
    // opcode byte and 0x5b as both PUSH data and JUMPDEST.
    bytecodes.new_buffer({0x00, 0x0c, 0x60, 0x5b, 0x5b, 0x00, 0x00, 0x05});

    test_big_zkevm_bytecode<big_field_type>(bytecodes, bytecodes, 32, 2);
    test_small_zkevm_bytecode<small_field_type>(bytecodes, bytecodes, 32, 2);
}

BOOST_AUTO_TEST_CASE(push_countdown_cannot_wrap_after_immediate) {
    if (!check_satisfiability) {
        return;
    }

    using field_type = small_field_type::small_subfield;
    using value_type = field_type::value_type;
    constexpr auto stage = GenerationStage::assignment;
    constexpr std::size_t is_opcode_column = 3;
    using bytecode_table = zkevm_small_field::bytecode_table<field_type, stage>;
    using bytecode_hash_table = zkevm_small_field::bytecode_hash_table<field_type, stage>;
    using keccak_table = zkevm_small_field::keccak_table<field_type, stage>;
    const std::size_t push_countdown_column =
        bytecode_table::get_witness_amount() +
        std::max(bytecode_hash_table::get_witness_amount(), keccak_table::get_witness_amount()) + 2;

    zkevm_small_field::bytecode<field_type, stage>::input_type input;
    input.rlc_challenge = 7;
    input.bytecodes.new_buffer({0x60, 0x5b, 0x5b, 0x00});
    input.keccak_buffers = input.bytecodes;
    circuit_builder<field_type, zkevm_small_field::bytecode, std::size_t, std::size_t, std::size_t> builder(32, 2, 5);
    auto [assignment, component, description] = builder.assign(input);

    // PUSH1 consumes the first 0x5b. The second 0x5b opens a JUMPDEST.
    BOOST_CHECK_EQUAL(assignment.witness(is_opcode_column, 2), value_type(0));
    BOOST_CHECK_EQUAL(assignment.witness(is_opcode_column, 3), value_type(1));
    BOOST_REQUIRE(builder.is_satisfied(assignment));

    // Try to turn the last two instructions into more PUSH data by
    // decrementing the zero countdown modulo the field characteristic.
    assignment.witness(is_opcode_column, 3) = 0;
    assignment.witness(is_opcode_column, 4) = 0;
    assignment.witness(push_countdown_column, 3) = -value_type(1);
    assignment.witness(push_countdown_column, 4) = -value_type(2);
    BOOST_CHECK(!builder.is_satisfied(assignment));
}

BOOST_AUTO_TEST_CASE(one_contract) {
    nil::blueprint::bbf::zkevm_keccak_buffers input;
    input.new_buffer(hex_string_to_bytes(bytecode_for));

    nil::blueprint::bbf::zkevm_keccak_buffers keccak_input;
    keccak_input.new_buffer(hex_string_to_bytes(bytecode_for));
    keccak_input.new_buffer(hex_string_to_bytes("0xffaa"));
    keccak_input.new_buffer(hex_string_to_bytes("0x00ed"));
    keccak_input.new_buffer(hex_string_to_bytes("0xffaa12312384710283470321894798234702918470189347"));
    test_big_zkevm_bytecode<big_field_type>(input, keccak_input, 1000, 30);
    test_small_zkevm_bytecode<small_field_type>(input, keccak_input, 1000, 30);
}

BOOST_AUTO_TEST_CASE(two_contracts) {
    nil::blueprint::bbf::zkevm_keccak_buffers input;
    input.new_buffer(hex_string_to_bytes(bytecode_for));
    input.new_buffer(hex_string_to_bytes(bytecode_addition));

    nil::blueprint::bbf::zkevm_keccak_buffers keccak_input;
    keccak_input.new_buffer(hex_string_to_bytes(bytecode_for));
    keccak_input.new_buffer(hex_string_to_bytes(bytecode_addition));

    test_big_zkevm_bytecode<big_field_type>(input, keccak_input, 5000, 30);
    test_small_zkevm_bytecode<small_field_type>(input, keccak_input, 5000, 30);
}

BOOST_AUTO_TEST_CASE(mstore8) {
    nil::blueprint::bbf::zkevm_keccak_buffers input;
    input.new_buffer(hex_string_to_bytes(bytecode_mstore8));

    nil::blueprint::bbf::zkevm_keccak_buffers keccak_input;
    keccak_input.new_buffer(hex_string_to_bytes(bytecode_mstore8));
    keccak_input.new_buffer(hex_string_to_bytes("0xffaa"));
    keccak_input.new_buffer(hex_string_to_bytes("0x00ed"));
    keccak_input.new_buffer(hex_string_to_bytes("0xffaa12312384710283470321894798234702918470189347"));
    test_big_zkevm_bytecode<big_field_type>(input, keccak_input, 10000, 50);
    test_small_zkevm_bytecode<small_field_type>(input, keccak_input, 10000, 50);
}

BOOST_AUTO_TEST_CASE(not_hashed) {
    nil::blueprint::bbf::zkevm_keccak_buffers input;
    input.new_buffer(hex_string_to_bytes(bytecode_for));
    input.new_buffer(hex_string_to_bytes(bytecode_addition));

    nil::blueprint::bbf::zkevm_keccak_buffers keccak_input;
    keccak_input.new_buffer(hex_string_to_bytes(bytecode_for));
    keccak_input.new_buffer(hex_string_to_bytes(bytecode_for));
    keccak_input.new_buffer(hex_string_to_bytes("0xffaa"));
    keccak_input.new_buffer(hex_string_to_bytes("0x00ed"));
    keccak_input.new_buffer(hex_string_to_bytes("0xffaa12312384710283470321894798234702918470189347"));

    test_big_zkevm_bytecode<big_field_type>(input, keccak_input, 5000, 50, false);
    test_small_zkevm_bytecode<small_field_type>(input, keccak_input, 5000, 50, false);
}

BOOST_AUTO_TEST_CASE(new_error) {
    nil::blueprint::bbf::zkevm_keccak_buffers input;
    std::string bytecode2 =
        "0x608060405234801561000f575f80fd5b5060043610610029575f3560e01c806364b3cfe61461002d575b5f80fd5b6100476004803603"
        "81019061004291906100d6565b61005d565b6040516100549190610110565b60405180910390f35b5f8060405180606001604052806029"
        "815260200161019e6029913990505f835190505f8081548092919061009090610156565b91905055508092505050919050565b5f80fd5b"
        "5f819050919050565b6100b5816100a3565b81146100bf575f80fd5b50565b5f813590506100d0816100ac565b92915050565b5f602082"
        "840312156100eb576100ea61009f565b5b5f6100f8848285016100c2565b91505092915050565b61010a816100a3565b82525050565b5f"
        "6020820190506101235f830184610101565b92915050565b7f4e487b710000000000000000000000000000000000000000000000000000"
        "00005f52601160045260245ffd5b5f610160826100a3565b91507fffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffff820361019257610191610129565b5b60018201905091905056fe112233445566778899ffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffff";

    input.new_buffer(hex_string_to_bytes(bytecode2));

    nil::blueprint::bbf::zkevm_keccak_buffers keccak_input;
    keccak_input.new_buffer(hex_string_to_bytes(bytecode2));
    test_small_zkevm_bytecode<small_field_type>(input, keccak_input, 5000, 50);
}

BOOST_AUTO_TEST_SUITE_END()
