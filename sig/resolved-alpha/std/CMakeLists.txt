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

set(RESOLVED_ALPHA_ALLOWED_MODES 160f 160s 256f 256s 384f 384s 512f 512s)
pqmagic_resolve_reference_modes(
    RESOLVED_ALPHA_SELECTED_MODES
    "ReSolveD-alpha"
    RESOLVED_ALPHA_MODES
    "${RESOLVED_ALPHA_ALLOWED_MODES}"
)
set(RESOLVED_ALPHA_CORE_FILES
    bavc.c enc.c prg.c fields.c instances.c quicksilver.c rsd.c random_oracle.c
    tccr.c universal_hashing.c utils.c voleith_impl.c vole.c auxfunc.c
    SIG_AlgorithmInstance.c
)

foreach(MODE IN LISTS RESOLVED_ALPHA_SELECTED_MODES)
    set(MODE_DIR ${CMAKE_CURRENT_SOURCE_DIR}/${MODE})
    set(MODE_SOURCES "")
    foreach(SOURCE_FILE IN LISTS RESOLVED_ALPHA_CORE_FILES)
        list(APPEND MODE_SOURCES ${MODE_DIR}/${SOURCE_FILE})
    endforeach()
    set(TARGET_NAME resolved_alpha_${MODE})
    set(NAMESPACE_PREFIX pqmagic_resolved_alpha_${MODE}_std_)
    pqmagic_add_reference_variant(${TARGET_NAME} ${NAMESPACE_PREFIX}
        NAMESPACE_HEADER ${CMAKE_CURRENT_SOURCE_DIR}/namespace.h
        OUTPUT_NAME pqmagic_resolved_alpha_${MODE}_std
        SOURCES ${MODE_SOURCES}
        INCLUDE_DIRECTORIES ${MODE_DIR} ${CMAKE_SOURCE_DIR}
        DEFINITIONS XOF_PSEUDO PQMAGIC_USE_SYSTEM_RANDOM
    )

    if(ENABLE_TEST)
        pqmagic_add_test_module(test_resolved_alpha_${MODE}
            ${CMAKE_CURRENT_SOURCE_DIR}/test/test_resolved_alpha.c
            $<TARGET_OBJECTS:${TARGET_NAME}_objects> $<TARGET_OBJECTS:randombytes>)
        target_include_directories(test_resolved_alpha_${MODE} PRIVATE ${MODE_DIR})
        target_compile_definitions(test_resolved_alpha_${MODE} PRIVATE
            XOF_PSEUDO PQMAGIC_USE_SYSTEM_RANDOM PQMAGIC_NAMESPACE_PREFIX=${NAMESPACE_PREFIX})
        target_compile_options(test_resolved_alpha_${MODE} PRIVATE -include ${CMAKE_CURRENT_SOURCE_DIR}/namespace.h)
        set_target_properties(test_resolved_alpha_${MODE} PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR})
    endif()



    if(ENABLE_KAT)
        set(KAT_SOURCES ${MODE_SOURCES})
        list(REMOVE_ITEM KAT_SOURCES ${MODE_DIR}/SIG_AlgorithmInstance.c)
        list(APPEND KAT_SOURCES ${MODE_DIR}/drng.c ${MODE_DIR}/SIG_AlgorithmInstance.c ${MODE_DIR}/KAT_SIG.c)
        pqmagic_add_test_module(kat_resolved_alpha_${MODE} ${KAT_SOURCES})
        target_include_directories(kat_resolved_alpha_${MODE} PRIVATE ${MODE_DIR})
        target_compile_definitions(kat_resolved_alpha_${MODE} PRIVATE
            XOF_PSEUDO PQMAGIC_NAMESPACE_PREFIX=pqmagic_kat_resolved_alpha_${MODE}_)
        target_compile_options(kat_resolved_alpha_${MODE} PRIVATE -include ${CMAKE_CURRENT_SOURCE_DIR}/namespace.h)
        set_target_properties(kat_resolved_alpha_${MODE} PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR})
    endif()
endforeach()

set(SUPPORT_ALG_OBJECT_TARGET ${SUPPORT_ALG_OBJECT_TARGET} PARENT_SCOPE)
