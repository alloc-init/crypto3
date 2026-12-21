#---------------------------------------------------------------------------#
# Copyright (c) 2018-2020 Mikhail Komarov <nemo@nil.foundation>
#
# Distributed under the Boost Software License, Version 1.0
# See accompanying file LICENSE_1_0.txt or copy at
# http://www.boost.org/LICENSE_1_0.txt
#---------------------------------------------------------------------------#

include(CMTest)

target_include_directories(${CMAKE_WORKSPACE_NAME}_${CURRENT_PROJECT_NAME} INTERFACE
        "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>"
        "$<BUILD_INTERFACE:${CMAKE_BINARY_DIR}/include>")

cm_test_link_libraries(${CMAKE_WORKSPACE_NAME}_${CURRENT_PROJECT_NAME}
        ${CMAKE_WORKSPACE_NAME}::random

        marshalling::crypto3_zk

        Boost::unit_test_framework
        Boost::log)
set_target_properties(${CMAKE_WORKSPACE_NAME}_${CURRENT_PROJECT_NAME} PROPERTIES CXX_STANDARD 23)

if(PROFILING_ENABLED)
    add_definitions(-DPROFILING_ENABLED)
endif()

macro(define_zk_test test)
    get_filename_component(name ${test} NAME)
    string(REPLACE "/" "_" full_test_name ${CMAKE_WORKSPACE_NAME}_${CURRENT_PROJECT_NAME}_${test}_test)

    cm_test(NAME ${full_test_name} SOURCES ${test}.cpp)

    target_include_directories(${full_test_name} PRIVATE
            "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>"
            "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../test_tools/include>"
            "$<BUILD_INTERFACE:${CMAKE_BINARY_DIR}/include>"

            ${Boost_INCLUDE_DIRS})

    set_target_properties(${full_test_name} PROPERTIES CXX_STANDARD 23)

    if(CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
        target_compile_options(${full_test_name} PRIVATE "-fconstexpr-steps=2147483647")
    elseif(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
        target_compile_options(${full_test_name} PRIVATE "-fconstexpr-ops-limit=4294967295")
    endif()
endmacro()

set(TESTS_NAMES
        "commitment/lpc"
        "commitment/fri"
        "commitment/kzg"
        "commitment/fold_polynomial"
        "commitment/pedersen"
        "commitment/proof_of_knowledge"
        "commitment/powers_of_tau"
        "commitment/r1cs_gg_ppzksnark_mpc"
        "commitment/type_traits"
        "commitment/proof_of_work"

        "math/expression"
        "math/dag_expression_evaluator"

        "routing_algorithms/test_routing_algorithms"

        "relations/numeric/bit_comparison"
        "relations/numeric/bqs"
        "relations/numeric/bqs_fp"
        "relations/numeric/bqs_fp2"
        "relations/numeric/bqs_points"
        "relations/numeric/bqs_extension_field"
        "relations/numeric/bqs_pairing"
        "relations/numeric/r1cs_arithmetic"
        "relations/numeric/r1cs_builder"
        "relations/numeric/r1cs_word"
        "relations/numeric/r1cs"
        "relations/numeric/r1cs_to_modified_sap"
        "relations/numeric/private_scalar_buffers"
        "relations/numeric/qap"
        "relations/numeric/sap"
        "relations/numeric/modified_sap"

        "systems/ppsnark/modified_sap_generator"
        "systems/ppsnark/modified_sap_pairing_policy"
        "systems/ppsnark/modified_sap_prover"
        "systems/ppsnark/modified_sap_transcript"
        "systems/ppsnark/modified_sap_verifier"

        "systems/plonk/placeholder/placeholder_circuits"
        "systems/plonk/placeholder/placeholder_circuits_dFRI"
        # TODO(ioxid): Mersenne31 is unsupported for now.
        # "systems/plonk/placeholder/placeholder_mersenne31"
        "systems/plonk/placeholder/placeholder_koalabear"
        # bc: disabling babybear for now, Nil changes require special multiprecision interface for 32 bit integers
        # "systems/plonk/placeholder/placeholder_babybear"
        "systems/plonk/placeholder/placeholder_lookup_argument"
        "systems/plonk/placeholder/placeholder_gate_argument"
        "systems/plonk/placeholder/placeholder_permutation_argument"
        "systems/plonk/placeholder/placeholder_kzg"
        "systems/plonk/placeholder/placeholder_hashes"
        "systems/plonk/placeholder/placeholder_curves"
        "systems/plonk/placeholder/placeholder_quotient_polynomial_chunks"

        "systems/ppzksnark/r1cs_gg_ppzksnark/checked_proving"
        "systems/ppzksnark/r1cs_gg_ppzksnark/groth16_bqs_statement"
        "systems/ppzksnark/r1cs_gg_ppzksnark/groth16_bqs"
        "systems/ppzksnark/r1cs_gg_ppzksnark/r1cs_gg_ppzksnark"
        "systems/ppzksnark/r1cs_ppzksnark/r1cs_ppzksnark"
        "systems/ppzksnark/r1cs_gg_ppzksnark/r1cs_gg_ppzksnark_aggregation_conformity"

        "transcript/transcript"

        "systems/plonk/plonk_constraint")

foreach(TEST_NAME ${TESTS_NAMES})
    define_zk_test(${TEST_NAME})
endforeach()

target_compile_definitions(${CMAKE_WORKSPACE_NAME}_${CURRENT_PROJECT_NAME}_relations_numeric_bqs_pairing_test
    PRIVATE BN254_PAIRING_TEST_VECTORS="${CMAKE_CURRENT_SOURCE_DIR}/../../algebra/test/data/pairing.json")

if(CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
    set(LOW_OPTIMIZATION_TESTS
        "commitment/lpc"
        "commitment/fri"
        "commitment/kzg"
        "commitment/powers_of_tau"
        "commitment/r1cs_gg_ppzksnark_mpc"
        "systems/plonk/placeholder/placeholder_circuits"
        "systems/plonk/placeholder/placeholder_circuits_dFRI"
        "systems/plonk/placeholder/placeholder_koalabear"
        "systems/plonk/placeholder/placeholder_lookup_argument"
        "systems/plonk/placeholder/placeholder_gate_argument"
        "systems/plonk/placeholder/placeholder_permutation_argument"
        "systems/plonk/placeholder/placeholder_kzg"
        "systems/plonk/placeholder/placeholder_hashes"
        "systems/plonk/placeholder/placeholder_curves"
        "systems/plonk/placeholder/placeholder_quotient_polynomial_chunks"
        "systems/ppzksnark/r1cs_gg_ppzksnark/r1cs_gg_ppzksnark"
        "systems/ppzksnark/r1cs_ppzksnark/r1cs_ppzksnark"
        "systems/ppzksnark/r1cs_gg_ppzksnark/r1cs_gg_ppzksnark_aggregation_conformity")

    foreach(TEST_NAME ${LOW_OPTIMIZATION_TESTS})
        string(REPLACE "/" "_" full_test_name ${CMAKE_WORKSPACE_NAME}_${CURRENT_PROJECT_NAME}_${TEST_NAME}_test)
        target_compile_options(${full_test_name} PRIVATE
            "$<$<OR:$<CONFIG:Release>,$<CONFIG:RelWithDebInfo>>:-O1>")
    endforeach()
endif()

if(BUILD_BENCH_TESTS)
    cm_add_test_subdirectory(bench_test)
endif()
