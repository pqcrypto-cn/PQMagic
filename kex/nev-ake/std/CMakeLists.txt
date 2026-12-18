# Copyright (c) 2017-2026 PQMagic Dev Team
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

include(${CMAKE_SOURCE_DIR}/cmake/PQMagicReference.cmake)
add_compile_options(${PQMAGIC_REFERENCE_WARNING_OPTIONS})

set(NEV_AKE_SOURCES
    poly.c ntt.c owpke.c owkem.c verify.c sample.c pack.c cca.c cpa.c ake.c
    symmetrics/hashkdf.c symmetrics/fips202.c symmetrics/auxfunc.c randombytes.c
)
if(USE_SHAKE)
    set(NEV_AKE_HASH_DEF USE_SHA3)
else()
    set(NEV_AKE_HASH_DEF USE_ICCS)
endif()
set(NEV_AKE_SOURCE_PATHS "")
foreach(SOURCE_FILE IN LISTS NEV_AKE_SOURCES)
    list(APPEND NEV_AKE_SOURCE_PATHS ${CMAKE_CURRENT_SOURCE_DIR}/${SOURCE_FILE})
endforeach()

# Mode order defines the 1-based PARAMS selector in params.h.
set(NEV_AKE_ALL_MODES
    512_769_c 1024_769_c 2048_769_c
    512_1409 1024_1409 2048_1409
    512_769 1024_769 2048_769
)
pqmagic_resolve_reference_modes(
    NEV_AKE_SELECTED_MODES
    "NEV-AKE"
    NEV_AKE_MODES
    "${NEV_AKE_ALL_MODES}"
)

foreach(NEV_AKE_MODE IN LISTS NEV_AKE_SELECTED_MODES)
    list(FIND NEV_AKE_ALL_MODES "${NEV_AKE_MODE}" NEV_AKE_MODE_INDEX)
    math(EXPR NEV_AKE_PARAM "${NEV_AKE_MODE_INDEX} + 1")
    set(TARGET_NAME nev_ake_${NEV_AKE_MODE})
    set(NAMESPACE_PREFIX pqmagic_nev_ake_${NEV_AKE_MODE}_std_)
    pqmagic_add_reference_variant(${TARGET_NAME} ${NAMESPACE_PREFIX}
        NAMESPACE_HEADER ${CMAKE_CURRENT_SOURCE_DIR}/namespace.h
        OUTPUT_NAME pqmagic_nev_ake_${NEV_AKE_MODE}_std
        SOURCES ${NEV_AKE_SOURCE_PATHS}
        INCLUDE_DIRECTORIES ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_CURRENT_SOURCE_DIR}/symmetrics
        DEFINITIONS PARAMS=${NEV_AKE_PARAM} ${NEV_AKE_HASH_DEF}
    )

    if(ENABLE_TEST)
        pqmagic_add_test_module(test_nev_ake_${NEV_AKE_MODE}
            test/test_nev_ake.c kat_test/KEX_AlgorithmInstance.c $<TARGET_OBJECTS:${TARGET_NAME}_objects>)
        target_include_directories(test_nev_ake_${NEV_AKE_MODE} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_CURRENT_SOURCE_DIR}/symmetrics)
        target_compile_definitions(test_nev_ake_${NEV_AKE_MODE} PRIVATE PARAMS=${NEV_AKE_PARAM} ${NEV_AKE_HASH_DEF}
            PQMAGIC_NAMESPACE_PREFIX=${NAMESPACE_PREFIX})
        target_compile_options(test_nev_ake_${NEV_AKE_MODE} PRIVATE -include ${CMAKE_CURRENT_SOURCE_DIR}/namespace.h)
        set_target_properties(test_nev_ake_${NEV_AKE_MODE} PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR})
    endif()



    if(ENABLE_KAT)
        set(KAT_TARGET kat_nev_ake_${NEV_AKE_MODE})
        pqmagic_add_test_module(${KAT_TARGET}
            poly.c ntt.c owpke.c owkem.c verify.c sample.c pack.c cca.c cpa.c ake.c
            symmetrics/hashkdf.c symmetrics/fips202.c symmetrics/auxfunc.c
            kat_test/rng.c kat_test/drng.c kat_test/KEX_AlgorithmInstance.c kat_test/KAT_KEX.c)
        target_include_directories(${KAT_TARGET} PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_CURRENT_SOURCE_DIR}/symmetrics ${CMAKE_CURRENT_SOURCE_DIR}/kat_test)
        target_compile_definitions(${KAT_TARGET} PRIVATE PARAMS=${NEV_AKE_PARAM} USE_ICCS
            PQMAGIC_NAMESPACE_PREFIX=pqmagic_kat_nev_ake_${NEV_AKE_MODE}_)
        target_compile_options(${KAT_TARGET} PRIVATE -include ${CMAKE_CURRENT_SOURCE_DIR}/namespace.h
            -Wno-incompatible-pointer-types-discards-qualifiers -Wno-pointer-sign)
        set_target_properties(${KAT_TARGET} PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR})
    endif()
endforeach()

set(SUPPORT_ALG_OBJECT_TARGET ${SUPPORT_ALG_OBJECT_TARGET} PARENT_SCOPE)
