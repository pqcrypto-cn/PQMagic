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

set(AIGIS_ENC_PLUS_SOURCES
    cbd.c fips202.c poly.c reduce.c precomp.c ntt.c polyvec.c owcpa.c kem.c
    verify.c hashkdf.c gen_a.c pack.c randombytes.c
)
if(USE_SHAKE)
    set(AIGIS_ENC_PLUS_HASH_DEF USE_SHA3)
    set(AIGIS_ENC_PLUS_INCLUDE_DIRS ${CMAKE_CURRENT_SOURCE_DIR})
    set(AIGIS_ENC_PLUS_TEST_EXTRA_SOURCES "")
else()
    set(AIGIS_ENC_PLUS_HASH_DEF USE_NICCS_API)
    list(APPEND AIGIS_ENC_PLUS_SOURCES kat_test/auxfunc.c)
    set(AIGIS_ENC_PLUS_INCLUDE_DIRS ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_CURRENT_SOURCE_DIR}/kat_test)
    set(AIGIS_ENC_PLUS_TEST_EXTRA_SOURCES kat_test/drng.c)
endif()
set(AIGIS_ENC_PLUS_SOURCE_PATHS "")
foreach(SOURCE_FILE IN LISTS AIGIS_ENC_PLUS_SOURCES)
    list(APPEND AIGIS_ENC_PLUS_SOURCE_PATHS ${CMAKE_CURRENT_SOURCE_DIR}/${SOURCE_FILE})
endforeach()

set(AIGIS_ENC_PLUS_ALLOWED_MODES 1 2 3)
pqmagic_resolve_reference_modes(
    AIGIS_ENC_PLUS_SELECTED_MODES
    "Aigis-Enc+"
    AIGIS_ENC_PLUS_MODES
    "${AIGIS_ENC_PLUS_ALLOWED_MODES}"
)

foreach(MODE IN LISTS AIGIS_ENC_PLUS_SELECTED_MODES)
    set(TARGET_NAME aigis_enc_plus_${MODE})
    set(NAMESPACE_PREFIX pqmagic_aigis_enc_plus_${MODE}_std_)
    pqmagic_add_reference_variant(${TARGET_NAME} ${NAMESPACE_PREFIX}
        NAMESPACE_HEADER ${CMAKE_CURRENT_SOURCE_DIR}/namespace.h
        OUTPUT_NAME pqmagic_aigis_enc_plus_${MODE}_std
        SOURCES ${AIGIS_ENC_PLUS_SOURCE_PATHS}
        INCLUDE_DIRECTORIES ${AIGIS_ENC_PLUS_INCLUDE_DIRS}
        DEFINITIONS PARAMS=${MODE} ${AIGIS_ENC_PLUS_HASH_DEF}
    )

    if(ENABLE_TEST)
        pqmagic_add_test_module(test_aigis_enc_plus_${MODE}
            test/test_aigis_enc_plus.c kat_test/KEM_AlgorithmInstance.c
            ${AIGIS_ENC_PLUS_TEST_EXTRA_SOURCES} $<TARGET_OBJECTS:${TARGET_NAME}_objects>)
        target_include_directories(test_aigis_enc_plus_${MODE} PRIVATE ${AIGIS_ENC_PLUS_INCLUDE_DIRS})
        target_compile_definitions(test_aigis_enc_plus_${MODE} PRIVATE PARAMS=${MODE} ${AIGIS_ENC_PLUS_HASH_DEF}
            PQMAGIC_NAMESPACE_PREFIX=${NAMESPACE_PREFIX})
        target_compile_options(test_aigis_enc_plus_${MODE} PRIVATE -include ${CMAKE_CURRENT_SOURCE_DIR}/namespace.h)
        set_target_properties(test_aigis_enc_plus_${MODE} PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR})
    endif()



    if(ENABLE_KAT)
        set(KAT_TARGET kat_aigis_enc_plus_${MODE})
        pqmagic_add_test_module(${KAT_TARGET}
            cbd.c fips202.c poly.c reduce.c precomp.c ntt.c polyvec.c owcpa.c kem.c
            verify.c hashkdf.c gen_a.c pack.c
            kat_test/auxfunc.c kat_test/drng.c kat_test/rng.c
            kat_test/KEM_AlgorithmInstance.c kat_test/KAT_KEM.c)
        target_include_directories(${KAT_TARGET} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_CURRENT_SOURCE_DIR}/kat_test)
        target_compile_definitions(${KAT_TARGET} PRIVATE PARAMS=${MODE} USE_NICCS_API
            PQMAGIC_NAMESPACE_PREFIX=pqmagic_kat_aigis_enc_plus_${MODE}_)
        target_compile_options(${KAT_TARGET} PRIVATE -include ${CMAKE_CURRENT_SOURCE_DIR}/namespace.h
            -Wno-incompatible-pointer-types-discards-qualifiers -Wno-pointer-sign)
        set_target_properties(${KAT_TARGET} PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR})
    endif()
endforeach()

set(SUPPORT_ALG_OBJECT_TARGET ${SUPPORT_ALG_OBJECT_TARGET} PARENT_SCOPE)
