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

include_guard(GLOBAL)

# Preserve parameter-specific compilation without emitting a program per case.
function(pqmagic_add_test_module TARGET_NAME)
    set(SOURCES "")
    foreach(SOURCE IN LISTS ARGN)
        if(NOT SOURCE MATCHES "^\\$<TARGET_OBJECTS:")
            list(APPEND SOURCES "${SOURCE}")
        endif()
    endforeach()
    add_library(${TARGET_NAME} OBJECT ${SOURCES})
    target_compile_definitions(${TARGET_NAME} PRIVATE main=pqcli_${TARGET_NAME})
    set_property(GLOBAL APPEND PROPERTY PQMAGIC_TEST_MODULES ${TARGET_NAME})
endfunction()

function(pqmagic_finish_cli)
    if(NOT ENABLE_TEST AND NOT ENABLE_KAT AND NOT ENABLE_BENCH)
        return()
    endif()
    find_package(Python3 3.9 REQUIRED COMPONENTS Interpreter)
    set(CLI_DIR "${CMAKE_SOURCE_DIR}/tools/cli")
    set(GENERATED "${CMAKE_BINARY_DIR}/cli")
    file(MAKE_DIRECTORY "${GENERATED}")
    get_property(MODULES GLOBAL PROPERTY PQMAGIC_TEST_MODULES)
    set(CONFIG "${GENERATED}/targets.txt")
    file(WRITE "${CONFIG}" "")
    foreach(OBJECTS IN LISTS SUPPORT_ALG_OBJECT_TARGET)
        string(REGEX REPLACE "^\\$<TARGET_OBJECTS:(.*)>$" "\\1" OBJECT_TARGET "${OBJECTS}")
        file(APPEND "${CONFIG}" "algorithm|${OBJECT_TARGET}\n")
    endforeach()
    foreach(MODULE IN LISTS MODULES)
        file(APPEND "${CONFIG}" "module|${MODULE}\n")
        # Only test-private symbols need additional isolation. Existing algorithm
        # namespace macros take precedence in the generated header.
        if(MSVC)
            target_compile_options(${MODULE} PRIVATE "/FI${GENERATED}/${MODULE}.h")
        else()
            target_compile_options(${MODULE} PRIVATE "SHELL:-include \"${GENERATED}/${MODULE}.h\"")
        endif()
    endforeach()
    set(KAT_ENABLED OFF)
    if(ENABLE_KAT)
        set(KAT_ENABLED ON)
    endif()
    execute_process(COMMAND "${Python3_EXECUTABLE}" "${CLI_DIR}/generate_registry.py"
        --config "${CONFIG}" --output "${GENERATED}" --source "${CMAKE_SOURCE_DIR}"
        --kat "${KAT_ENABLED}" RESULT_VARIABLE STATUS)
    if(NOT STATUS EQUAL 0)
        message(FATAL_ERROR "Could not generate the CLI registry")
    endif()
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
        "${CLI_DIR}/generate_registry.py")
    if(ENABLE_KAT)
        set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
            "${CMAKE_SOURCE_DIR}/test_vectors/ngcc/manifest.tsv")
    endif()

    add_library(pqmagic_cli_algorithms OBJECT "${GENERATED}/algorithms.c")
    target_include_directories(pqmagic_cli_algorithms PRIVATE "${CLI_DIR}")
    foreach(PROGRAM test bench)
        if((PROGRAM STREQUAL "test" AND (ENABLE_TEST OR ENABLE_KAT)) OR
           (PROGRAM STREQUAL "bench" AND ENABLE_BENCH))
            add_executable(pqmagic_${PROGRAM} "${CLI_DIR}/main.c" "${CLI_DIR}/runner.c" "${CLI_DIR}/cycles.c"
                $<TARGET_OBJECTS:pqmagic_cli_algorithms>)
            target_include_directories(pqmagic_${PROGRAM} PRIVATE "${CLI_DIR}")
            target_link_libraries(pqmagic_${PROGRAM} PRIVATE pqmagic_static_target)
            target_compile_definitions(pqmagic_${PROGRAM} PRIVATE
                PQMAGIC_CLI_${PROGRAM}=1 PQMAGIC_DEFAULT_VECTORS="${CMAKE_SOURCE_DIR}/test_vectors"
                PQMAGIC_HASH_BACKEND="$<IF:$<BOOL:${USE_SHAKE}>,SHAKE,SM3>")
            install(TARGETS pqmagic_${PROGRAM} RUNTIME DESTINATION bin)
        endif()
    endforeach()
    if(TARGET pqmagic_test)
        target_sources(pqmagic_test PRIVATE "${GENERATED}/native_tests.c")
        foreach(MODULE IN LISTS MODULES)
            target_sources(pqmagic_test PRIVATE $<TARGET_OBJECTS:${MODULE}>)
        endforeach()
        if(ENABLE_KAT)
            find_package(OpenSSL REQUIRED COMPONENTS Crypto)
            find_package(ZLIB REQUIRED)
            add_library(pqmagic_test_system_rng OBJECT "${CMAKE_SOURCE_DIR}/utils/randombytes.c")
            target_compile_definitions(pqmagic_test_system_rng PRIVATE randombytes=pqcli_system_randombytes)
            add_library(pqmagic_test_drbg OBJECT "${CMAKE_SOURCE_DIR}/utils/rng.c")
            target_compile_definitions(pqmagic_test_drbg PRIVATE randombytes=pqcli_drbg_randombytes
                randombytes_init=pqcli_drbg_init)
            target_link_libraries(pqmagic_test_drbg PRIVATE OpenSSL::Crypto)
            target_sources(pqmagic_test PRIVATE "${CLI_DIR}/saved_kat.c"
                "${CMAKE_SOURCE_DIR}/tests/kat_randombytes.c"
                $<TARGET_OBJECTS:pqmagic_test_system_rng> $<TARGET_OBJECTS:pqmagic_test_drbg>)
            target_compile_definitions(pqmagic_test PRIVATE PQMAGIC_CLI_KAT=1 PQMAGIC_KAT_SYSTEM_FALLBACK=1)
            target_link_libraries(pqmagic_test PRIVATE OpenSSL::Crypto ZLIB::ZLIB)
            install(DIRECTORY "${CMAKE_SOURCE_DIR}/test_vectors/" DESTINATION share/pqmagic/test_vectors)
        endif()
        include("${GENERATED}/ctest.cmake")
        set(CLI_CHECK_ARGS --test $<TARGET_FILE:pqmagic_test>)
        if(TARGET pqmagic_bench)
            list(APPEND CLI_CHECK_ARGS --bench $<TARGET_FILE:pqmagic_bench>)
        endif()
        if(ENABLE_KAT)
            if(USE_SHAKE)
                set(LEGACY_BACKEND fips202)
            else()
                set(LEGACY_BACKEND sm3)
            endif()
            list(APPEND CLI_CHECK_ARGS --vectors "${CMAKE_SOURCE_DIR}/test_vectors" --backend ${LEGACY_BACKEND})
        endif()
        add_test(NAME cli_contract COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_SOURCE_DIR}/tests/check_cli.py" ${CLI_CHECK_ARGS})
        set_tests_properties(cli_contract PROPERTIES LABELS cli TIMEOUT 120)
    endif()
endfunction()
