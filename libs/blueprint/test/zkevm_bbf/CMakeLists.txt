set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS}")

include(zkevm_bbf_tests_list.cmake)

include(CMTest)

cm_test_link_libraries(${CMAKE_WORKSPACE_NAME}_${CURRENT_PROJECT_NAME}
        crypto3::blueprint
        crypto3::algebra
        crypto3::zk
        crypto3::random
        crypto3::hash
        marshalling::crypto3_multiprecision
        marshalling::crypto3_algebra
        marshalling::crypto3_zk
        marshalling::core
        Boost::unit_test_framework)

# CTest runs these helpers in separate prover and verifier processes.
function(add_zkevm_proof_driver target source)
    add_executable(${target} ${source})
    cm_mark_as_test(${target})
    target_compile_features(${target} PRIVATE cxx_std_23)
    target_link_libraries(${target} PRIVATE crypto3::blueprint marshalling::crypto3_zk
            marshalling::crypto3_containers marshalling::crypto3_math)
endfunction()

add_zkevm_proof_driver(blueprint_nil_execution_block nil_execution_block_driver.cpp)
add_zkevm_proof_driver(blueprint_ethereum_l1_block ethereum_l1_storage_vm/ethereum_l1_block.cpp)
add_zkevm_proof_driver(blueprint_ethereum_l1_execution_path ethereum_l1_storage_vm/backend.cpp)
add_zkevm_proof_driver(blueprint_ethereum_l1_reusable_execution ethereum_l1_storage_vm/reusable_cpu.cpp)
add_zkevm_proof_driver(blueprint_ethereum_l1_native_keccak ethereum_l1_storage_vm/ethereum_l1_native_keccak.cpp)
add_zkevm_proof_driver(blueprint_ethereum_l1_native_keccak_fp8 ethereum_l1_storage_vm/ethereum_l1_native_keccak.cpp)
target_compile_definitions(blueprint_ethereum_l1_native_keccak_fp8 PRIVATE BLUEPRINT_KECCAK_BABYBEAR_FP8)

add_executable(blueprint_ethereum_l1_public_data ethereum_l1_storage_vm/public_data.cpp)
cm_mark_as_test(blueprint_ethereum_l1_public_data)
target_link_libraries(blueprint_ethereum_l1_public_data PRIVATE crypto3::blueprint)

foreach(TEST_FILE ${ZKEVM_BBF_TESTS_FILES})
    define_custom_blueprint_test(${TEST_FILE} "blueprint")
endforeach()

# The compact trace runs with the regular unit tests. Larger historical traces are distributed separately.
add_test(NAME blueprint_zkevm_bbf_vmtrace_historical
    COMMAND blueprint_zkevm_bbf_vmtrace_test --run_test=zkevm_bbf_hardhat)
set_tests_properties(blueprint_zkevm_bbf_vmtrace_historical PROPERTIES LABELS crypto3-blueprint)
if(NOT IS_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/data/vmtrace")
    set_tests_properties(blueprint_zkevm_bbf_vmtrace_historical PROPERTIES DISABLED TRUE)
endif()

add_test(NAME blueprint_zkevm_bbf_ethereum_l1_state_commitment_proof
    COMMAND blueprint_zkevm_bbf_ethereum_l1_state_commitment_test -- --proof)
set_tests_properties(blueprint_zkevm_bbf_ethereum_l1_state_commitment_proof PROPERTIES
    LABELS crypto3-blueprint ENVIRONMENT "NIL_CO3_TEST_LAMBDA=64")

add_test(NAME blueprint_zkevm_bbf_memory_access_halt_proof
    COMMAND blueprint_zkevm_bbf_opcodes_exceptional_halt_test --run_test=nested_memory_access_halts -- --proof)
set_tests_properties(blueprint_zkevm_bbf_memory_access_halt_proof PROPERTIES
    LABELS crypto3-blueprint ENVIRONMENT "NIL_CO3_TEST_LAMBDA=64")

target_link_libraries(blueprint_zkevm_bbf_ethereum_l1_block_test
        marshalling::crypto3_containers marshalling::crypto3_math)
target_link_libraries(blueprint_zkevm_bbf_recursion_settlement_transcript_test
        marshalling::crypto3_containers marshalling::crypto3_math)
target_link_libraries(blueprint_zkevm_bbf_recursion_keccak_merkle_opening_test
        marshalling::crypto3_containers marshalling::crypto3_math)
target_link_libraries(blueprint_zkevm_bbf_recursion_settlement_fri_query_test
        marshalling::crypto3_containers marshalling::crypto3_math)
target_link_libraries(blueprint_zkevm_bbf_recursion_ethereum_transfers_dfri_test
        marshalling::crypto3_containers marshalling::crypto3_math)
add_dependencies(blueprint_zkevm_bbf_nil_execution_block_test blueprint_nil_execution_block)
add_dependencies(blueprint_zkevm_bbf_ethereum_l1_block_test blueprint_ethereum_l1_block)
# Prove the archived transfer and verify it in a separate process against the pinned block hashes.
set(ethereum_transfer_fixture "${CMAKE_CURRENT_SOURCE_DIR}/data/ethereum_l1_transfer")
set(ethereum_mainnet_args "${ethereum_transfer_fixture}/mainnet.json"
    f0e97e1cf7a7d7935d24be7746918ce2751ea81f7cd93c939ed482ece5f5091b
    2030f0f12bfc64e7b50e381089b9902f9ccbfebae659dfaf0cbe020f09fd0dc3)
set(ethereum_fresh_proof "${CMAKE_CURRENT_BINARY_DIR}/ethereum_l1_mainnet.proof")
add_test(NAME blueprint_zkevm_bbf_ethereum_l1_cli_prove
    COMMAND blueprint_ethereum_l1_block prove ${ethereum_mainnet_args} "${ethereum_fresh_proof}")
add_test(NAME blueprint_zkevm_bbf_ethereum_l1_cli_verify
    COMMAND blueprint_ethereum_l1_block verify ${ethereum_mainnet_args} "${ethereum_fresh_proof}")
set_tests_properties(blueprint_zkevm_bbf_ethereum_l1_cli_prove PROPERTIES
    FIXTURES_SETUP ethereum_l1_proof LABELS crypto3-blueprint)
set_tests_properties(blueprint_zkevm_bbf_ethereum_l1_cli_verify PROPERTIES
    FIXTURES_REQUIRED ethereum_l1_proof LABELS crypto3-blueprint)

set(ethereum_body_proof "${CMAKE_CURRENT_BINARY_DIR}/ethereum_l1_body.proof")
set(ethereum_body_args "${ethereum_transfer_fixture}/mainnet.json"
    2030f0f12bfc64e7b50e381089b9902f9ccbfebae659dfaf0cbe020f09fd0dc3 "${ethereum_body_proof}")
add_test(NAME blueprint_zkevm_bbf_ethereum_l1_body_prove
    COMMAND blueprint_ethereum_l1_native_keccak prove-body ${ethereum_body_args})
add_test(NAME blueprint_zkevm_bbf_ethereum_l1_body_verify
    COMMAND blueprint_ethereum_l1_native_keccak verify-body ${ethereum_body_args})
set_tests_properties(blueprint_zkevm_bbf_ethereum_l1_body_prove PROPERTIES
    FIXTURES_SETUP ethereum_l1_body LABELS crypto3-blueprint)
set_tests_properties(blueprint_zkevm_bbf_ethereum_l1_body_verify PROPERTIES
    FIXTURES_REQUIRED ethereum_l1_body LABELS crypto3-blueprint)

set(ethereum_storage_fixture "${CMAKE_CURRENT_SOURCE_DIR}/data/ethereum_l1_storage")
set(ethereum_storage_args "${ethereum_storage_fixture}/mainnet.json"
    d6a87cc498b4e664d4405e402ea8fc47f08dca643c9a1a7203281688728255d3
    293ef33062b33d4cee85734059c883d35e1c06e2a05de63720bbf967fb987edf)
set(ethereum_settlement_proof "${CMAKE_CURRENT_BINARY_DIR}/ethereum_l1_call_settlement.proof")
add_test(NAME blueprint_zkevm_bbf_ethereum_l1_call_settlement_prove
    COMMAND blueprint_ethereum_l1_block prove-call-settlement ${ethereum_storage_args} "${ethereum_settlement_proof}")
add_test(NAME blueprint_zkevm_bbf_ethereum_l1_call_settlement
    COMMAND blueprint_ethereum_l1_block verify-call-settlement ${ethereum_storage_args} "${ethereum_settlement_proof}")
set_tests_properties(blueprint_zkevm_bbf_ethereum_l1_call_settlement_prove PROPERTIES
    FIXTURES_SETUP ethereum_l1_call_settlement LABELS crypto3-blueprint)
set_tests_properties(blueprint_zkevm_bbf_ethereum_l1_call_settlement PROPERTIES
    FIXTURES_REQUIRED ethereum_l1_call_settlement LABELS crypto3-blueprint)

find_package(Python3 3.9 QUIET COMPONENTS Interpreter)
if(Python3_Interpreter_FOUND)
    foreach(backend IN ITEMS babybear bn254_compact bn254_wide)
        set(helper blueprint_zkevm_bbf_${backend}_keys_test_helper)
        add_executable(${helper} execution_keys/runner.cpp)
        cm_mark_as_test(${helper})
        target_compile_features(${helper} PRIVATE cxx_std_23)
        target_link_libraries(${helper} PRIVATE crypto3::blueprint marshalling::crypto3_zk
                marshalling::crypto3_containers marshalling::crypto3_math)
        target_compile_definitions(${helper} PRIVATE TEST_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/data/")
        if(backend MATCHES "^bn254")
            target_compile_definitions(${helper} PRIVATE BLUEPRINT_TEST_BN254_EXECUTION)
        endif()
        if(backend STREQUAL "bn254_wide")
            target_compile_definitions(${helper} PRIVATE BLUEPRINT_TEST_BN254_WIDE)
        endif()
    endforeach()
    set(key_test "${CMAKE_CURRENT_SOURCE_DIR}/execution_keys/check.py")
    set(key_manifest "${CMAKE_CURRENT_SOURCE_DIR}/execution_keys/fingerprints.json")
    add_test(NAME blueprint_zkevm_bbf_babybear_execution_keys
        COMMAND "${Python3_EXECUTABLE}" -I -S -B "${key_test}"
                "$<TARGET_FILE:blueprint_zkevm_bbf_babybear_keys_test_helper>" babybear "${key_manifest}")
    add_test(NAME blueprint_zkevm_bbf_bn254_execution_keys
        COMMAND "${Python3_EXECUTABLE}" -I -S -B "${key_test}"
                "$<TARGET_FILE:blueprint_zkevm_bbf_bn254_compact_keys_test_helper>" bn254_compact "${key_manifest}"
                "$<TARGET_FILE:blueprint_zkevm_bbf_bn254_wide_keys_test_helper>")
    set_tests_properties(blueprint_zkevm_bbf_babybear_execution_keys blueprint_zkevm_bbf_bn254_execution_keys
        PROPERTIES LABELS crypto3-blueprint RESOURCE_LOCK generic_execution_native_proofs TIMEOUT 14400)
    add_custom_target(check_generic_execution_keys
        COMMAND "${CMAKE_CTEST_COMMAND}" --test-dir "${CMAKE_BINARY_DIR}" -C "$<CONFIG>"
                -R "^blueprint_zkevm_bbf_(babybear|bn254)_execution_keys$" --no-tests=error --output-on-failure
        DEPENDS blueprint_zkevm_bbf_babybear_keys_test_helper blueprint_zkevm_bbf_bn254_compact_keys_test_helper
                blueprint_zkevm_bbf_bn254_wide_keys_test_helper USES_TERMINAL VERBATIM)
    add_test(NAME blueprint_zkevm_bbf_nil_execution_block_cli
        COMMAND "${Python3_EXECUTABLE}" -I -S -B "${CMAKE_CURRENT_SOURCE_DIR}/nil_execution_block_cli.py"
                "$<TARGET_FILE:blueprint_nil_execution_block>"
                "${CMAKE_CURRENT_SOURCE_DIR}/data/nil_execution_block/multiple_refunds_block.json")
    set_tests_properties(blueprint_zkevm_bbf_nil_execution_block_cli PROPERTIES LABELS crypto3-blueprint TIMEOUT 7200)
    add_custom_target(check_nil_execution_block
        COMMAND "${CMAKE_CTEST_COMMAND}" --test-dir "${CMAKE_BINARY_DIR}" -C "$<CONFIG>"
                -R "^blueprint_zkevm_bbf_nil_execution_block_(test|cli)$" --no-tests=error --output-on-failure
        DEPENDS blueprint_nil_execution_block blueprint_zkevm_bbf_nil_execution_block_test
        USES_TERMINAL VERBATIM)

    add_dependencies(blueprint_zkevm_bbf_ethereum_l1_block_test
        blueprint_ethereum_l1_reusable_execution blueprint_ethereum_l1_native_keccak blueprint_ethereum_l1_execution_path
        blueprint_ethereum_l1_public_data)
    add_test(NAME blueprint_zkevm_bbf_ethereum_l1_native_execution
        COMMAND "${Python3_EXECUTABLE}" -S -B "${CMAKE_CURRENT_SOURCE_DIR}/ethereum_l1_native_execution.py"
                "$<TARGET_FILE:blueprint_ethereum_l1_execution_path>")
    add_test(NAME blueprint_zkevm_bbf_ethereum_l1_native_keccak
        COMMAND "${Python3_EXECUTABLE}" -S -B "${CMAKE_CURRENT_SOURCE_DIR}/ethereum_l1_native_keccak.py"
                "$<TARGET_FILE:blueprint_ethereum_l1_native_keccak>")
    add_test(NAME blueprint_zkevm_bbf_ethereum_l1_keccak_fp8
        COMMAND "${Python3_EXECUTABLE}" -S -B "${CMAKE_CURRENT_SOURCE_DIR}/ethereum_l1_native_keccak.py"
                "$<TARGET_FILE:blueprint_ethereum_l1_native_keccak_fp8>" --check-fp8-against
                "$<TARGET_FILE:blueprint_ethereum_l1_native_keccak>")
    set_tests_properties(blueprint_zkevm_bbf_ethereum_l1_keccak_fp8 PROPERTIES LABELS crypto3-blueprint)
    add_test(NAME blueprint_zkevm_bbf_ethereum_l1_settlement_192
        COMMAND "${Python3_EXECUTABLE}" -I -S -B "${CMAKE_CURRENT_SOURCE_DIR}/ethereum_l1_settlement_192.py"
                "$<TARGET_FILE:blueprint_ethereum_l1_block>")
    set_tests_properties(blueprint_zkevm_bbf_ethereum_l1_settlement_192 PROPERTIES LABELS crypto3-blueprint TIMEOUT 900)
    add_test(NAME blueprint_zkevm_bbf_ethereum_l1_settlement_bundle
        COMMAND "${Python3_EXECUTABLE}" -S -B "${CMAKE_CURRENT_SOURCE_DIR}/ethereum_l1_settlement_bundle.py"
                "$<TARGET_FILE:blueprint_ethereum_l1_block>" 64)
    add_test(NAME blueprint_zkevm_bbf_ethereum_l1_settlement_bundle_192
        COMMAND "${Python3_EXECUTABLE}" -S -B "${CMAKE_CURRENT_SOURCE_DIR}/ethereum_l1_settlement_bundle.py"
                "$<TARGET_FILE:blueprint_ethereum_l1_block>" 192)
    set_tests_properties(blueprint_zkevm_bbf_ethereum_l1_settlement_bundle blueprint_zkevm_bbf_ethereum_l1_settlement_bundle_192
        PROPERTIES LABELS crypto3-blueprint TIMEOUT 7200)
    add_test(NAME blueprint_zkevm_bbf_ethereum_l1_transfers
        COMMAND "${Python3_EXECUTABLE}" -S -B "${CMAKE_CURRENT_SOURCE_DIR}/ethereum_l1_transfers.py"
                "$<TARGET_FILE:blueprint_ethereum_l1_block>")
    set_tests_properties(blueprint_zkevm_bbf_ethereum_l1_transfers PROPERTIES LABELS crypto3-blueprint)
    add_test(NAME blueprint_zkevm_bbf_ethereum_l1_transfers_dfri_file
        COMMAND "${Python3_EXECUTABLE}" -S -B "${CMAKE_CURRENT_SOURCE_DIR}/ethereum_l1_transfers_dfri.py"
                "$<TARGET_FILE:blueprint_ethereum_l1_block>")
    set_tests_properties(blueprint_zkevm_bbf_ethereum_l1_transfers_dfri_file PROPERTIES LABELS crypto3-blueprint)
    add_test(NAME blueprint_zkevm_bbf_ethereum_paris_contract_calls
        COMMAND "${Python3_EXECUTABLE}" -I -S -B "${CMAKE_CURRENT_SOURCE_DIR}/ethereum_paris_contract_calls.py"
                "$<TARGET_FILE:blueprint_ethereum_l1_block>")
    set_tests_properties(blueprint_zkevm_bbf_ethereum_paris_contract_calls PROPERTIES LABELS crypto3-blueprint TIMEOUT 1200)
    add_test(NAME blueprint_zkevm_bbf_ethereum_l1_keccak_pair
        COMMAND "${Python3_EXECUTABLE}" -S -B "${CMAKE_CURRENT_SOURCE_DIR}/ethereum_l1_keccak_pair.py"
                "$<TARGET_FILE:blueprint_ethereum_l1_native_keccak>")
    set_tests_properties(blueprint_zkevm_bbf_ethereum_l1_native_execution blueprint_zkevm_bbf_ethereum_l1_keccak_pair
        PROPERTIES LABELS crypto3-blueprint)
    set_tests_properties(blueprint_zkevm_bbf_ethereum_l1_native_keccak PROPERTIES LABELS crypto3-blueprint)
    add_test(NAME blueprint_zkevm_bbf_ethereum_l1_fixed_path
        COMMAND "${Python3_EXECUTABLE}" -S -B "${CMAKE_CURRENT_SOURCE_DIR}/ethereum_l1_native_block.py"
                --bin-dir "$<TARGET_FILE_DIR:blueprint_ethereum_l1_execution_path>" --jobs 3)
    add_test(NAME blueprint_zkevm_bbf_ethereum_l1_reusable_blocks
        COMMAND "${Python3_EXECUTABLE}" -S -B "${CMAKE_CURRENT_SOURCE_DIR}/ethereum_l1_reusable_block.py"
                --bin-dir "$<TARGET_FILE_DIR:blueprint_ethereum_l1_reusable_execution>" --jobs 3)
    set_tests_properties(blueprint_zkevm_bbf_ethereum_l1_fixed_path blueprint_zkevm_bbf_ethereum_l1_reusable_blocks PROPERTIES
        LABELS crypto3-blueprint PROCESSORS 3)
    set_tests_properties(blueprint_zkevm_bbf_ethereum_l1_fixed_path PROPERTIES TIMEOUT 7200)
    set_tests_properties(blueprint_zkevm_bbf_ethereum_l1_reusable_blocks PROPERTIES TIMEOUT 14400)

    add_custom_target(check_ethereum_l1
        COMMAND "${CMAKE_CTEST_COMMAND}" --test-dir "${CMAKE_BINARY_DIR}" -C "$<CONFIG>"
                -R "^blueprint_zkevm_bbf_(ethereum_l1_|ethereum_paris_|recursion_)" --no-tests=error --output-on-failure
        DEPENDS blueprint_zkevm_bbf_ethereum_l1_state_test blueprint_zkevm_bbf_ethereum_l1_state_commitment_test
                blueprint_zkevm_bbf_ethereum_l1_headers_test blueprint_zkevm_bbf_ethereum_l1_block_test
                blueprint_zkevm_bbf_ethereum_l1_body_roots_test blueprint_ethereum_l1_native_keccak_fp8
                blueprint_zkevm_bbf_ethereum_paris_heavy_precompiles_test blueprint_zkevm_bbf_ethereum_paris_runtime_test
                blueprint_zkevm_bbf_recursion_settlement_transcript_test
                blueprint_zkevm_bbf_recursion_keccak_merkle_opening_test
                blueprint_zkevm_bbf_recursion_settlement_fri_query_test
                blueprint_zkevm_bbf_recursion_ethereum_transfers_dfri_test
        USES_TERMINAL VERBATIM)
endif()

# Exercise the generated accessors of the pinned node wire schema when its
# protobuf compiler/runtime are available. The witness adapter is header-only.
find_package(Protobuf QUIET MODULE)
if(Protobuf_FOUND AND Protobuf_PROTOC_EXECUTABLE)
    protobuf_generate_cpp(NIL_MPT_PROTO_SRCS NIL_MPT_PROTO_HEADERS
        "${CMAKE_CURRENT_SOURCE_DIR}/data/nil_mpt_trace/traces.proto")
    define_custom_blueprint_test("${BLUEPRINT_TEST_ROOT}/zkevm_bbf/nil_mpt_trace" "blueprint")
    target_sources(blueprint_zkevm_bbf_nil_mpt_trace_test PRIVATE ${NIL_MPT_PROTO_SRCS} ${NIL_MPT_PROTO_HEADERS})
    target_include_directories(blueprint_zkevm_bbf_nil_mpt_trace_test PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
    target_link_libraries(blueprint_zkevm_bbf_nil_mpt_trace_test protobuf::libprotobuf)
endif()
