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

cmake_minimum_required(VERSION 3.16)

# PQMagic version.
project(PQMagic VERSION 1.1.0 LANGUAGES C)

enable_testing()

# Set c standard
set(CMAKE_BUILD_TYPE Release)
set(CMAKE_C_STANDARD 11)

# Select PQMagic Version.
# Open Source Version Only Support PQMagic-std.
set(PQMAGIC_VERSION "std" CACHE STRING "Set PQMagic version")

if(NOT PQMAGIC_VERSION STREQUAL "std")
    message(FATAL_ERROR "Open Source Version Only Support PQMagic-std. Please set PQMAGIC_VERSION as \"std\" or contact as for further high performance support.")
endif()
message(STATUS "Use PQMagic-${PQMAGIC_VERSION}")

# Check OS platform
if(CMAKE_SYSTEM_NAME STREQUAL "Windows")
    # Windows
    set(LIBRARY_PREFIX "lib")
    message(STATUS "Operating System: ${CMAKE_SYSTEM_NAME}.")
    
    # Handle different compilers on Windows
    if(MSVC)
        # MSVC compiler
        set(STATIC_LIB_SUFFIX ".lib")
        set(DYNAMIC_LIB_SUFFIX ".dll")
        set(COMMAND_AR ${CMAKE_AR})
    elseif(MINGW)
        # MinGW compiler
        set(STATIC_LIB_SUFFIX ".a")
        set(DYNAMIC_LIB_SUFFIX ".dll")
        set(COMMAND_AR ${CMAKE_AR})
    else()
        # Default to MSVC style if compiler not recognized (e.g., clang)
        set(STATIC_LIB_SUFFIX ".lib")
        set(DYNAMIC_LIB_SUFFIX ".dll")
        set(COMMAND_AR ${CMAKE_AR})
    endif()
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    # Linux
    set(LIBRARY_PREFIX "lib") 
    message(STATUS "Operating System: ${CMAKE_SYSTEM_NAME}.")
    set(STATIC_LIB_SUFFIX ".a")     
    set(DYNAMIC_LIB_SUFFIX ".so")
    set(COMMAND_AR ${CMAKE_AR})
elseif(CMAKE_SYSTEM_NAME STREQUAL "Darwin")
    # macOS
    set(LIBRARY_PREFIX "lib")    
    message(STATUS "Operating System: ${CMAKE_SYSTEM_NAME} - macOS")
    set(STATIC_LIB_SUFFIX ".a")     
    set(DYNAMIC_LIB_SUFFIX ".dylib")
    set(COMMAND_AR gar) # need binutils
else()
    # Other platform
    set(LIBRARY_PREFIX "lib")
    message(WARNING "Platform: ${CMAKE_SYSTEM_NAME} treat like Linux")
    set(STATIC_LIB_SUFFIX ".a")     
    set(DYNAMIC_LIB_SUFFIX ".so")
    set(COMMAND_AR ${CMAKE_AR}) # need binutils
endif()

# Set default algorithim mode.
## KEM
set(DEFAULT_KYBER_MODES 2 3 4 CACHE STRING "All modes for Kyber algorithm")
set(DEFAULT_ML_KEM_MODES 512 768 1024 CACHE STRING "All modes for ML-KEM algorithm (FIPS 203)")
set(DEFAULT_AIGIS_ENC_MODES 1 2 3 4 CACHE STRING "All modes for Aigis-enc algorithm")
set(DEFAULT_AIGIS_ENC_PLUS_MODES 1 2 3 CACHE STRING "All modes for Aigis-Enc+ algorithm")
set(DEFAULT_NEV_MODES
    512_769_c 1024_769_c 2048_769_c
    512_1409 1024_1409 2048_1409
    512_3329 1024_3329 2048_3329
    512_769 1024_769 2048_769
    CACHE STRING "All modes for NEV algorithm")
set(DEFAULT_QIMEN_PIKE_MODES ngcc-1 ngcc-2 ngcc-3 CACHE STRING "All modes for QIMEN-PIKE algorithm")
## KEX
set(DEFAULT_NEV_AKE_MODES
    512_769_c 1024_769_c 2048_769_c
    512_1409 1024_1409 2048_1409
    512_769 1024_769 2048_769
    CACHE STRING "All modes for NEV-AKE algorithm")
## SIG
set(DEFAULT_DILITHIUM_MODES 2 3 5 CACHE STRING "All modes for Dilithium algorithm")
set(DEFAULT_ML_DSA_MODES 44 65 87 CACHE STRING "All modes for ML-DSA algorithm (FIPS 204)")
set(DEFAULT_AIGIS_SIG_MODES 1 2 3 CACHE STRING "All modes for Aigis-sig algorithm")
set(DEFAULT_AIGIS_SIG_PLUS_MODES 1 2 3 CACHE STRING "All modes for Aigis-Sig+ algorithm")
set(DEFAULT_RESOLVED_ALPHA_MODES 160f 160s 256f 256s 384f 384s 512f 512s CACHE STRING "All modes for ReSolveD-alpha algorithm")
set(DEFAULT_SLH_DSA_MODES 
    slh-dsa-sm3-128f slh-dsa-sm3-128s 
    slh-dsa-sha2-128f slh-dsa-sha2-128s slh-dsa-sha2-192f slh-dsa-sha2-192s slh-dsa-sha2-256f slh-dsa-sha2-256s 
    slh-dsa-shake-128f slh-dsa-shake-128s slh-dsa-shake-192f slh-dsa-shake-192s slh-dsa-shake-256f slh-dsa-shake-256s 
    CACHE STRING "All modes for SLH-DSA (FIPS 205 / SPHINCS+) algorithm")
set(DEFAULT_SPHINCS_A_MODES 
    sphincs-a-sm3-128f sphincs-a-sm3-128s 
    sphincs-a-sha2-128f sphincs-a-sha2-128s sphincs-a-sha2-192f sphincs-a-sha2-192s sphincs-a-sha2-256f sphincs-a-sha2-256s 
    sphincs-a-shake-128f sphincs-a-shake-128s sphincs-a-shake-192f sphincs-a-shake-192s sphincs-a-shake-256f sphincs-a-shake-256s 
    CACHE STRING "All modes for SPHINCS-Alpha algorithm")
set(DEFAULT_THASH robust simple CACHE STRING "All thash modes for SLH-DSA (FIPS 205 / SPHINCS+) and SPHINCS-Alpha algorithm") # Could be robust and simple

# User can pass mode for alg mode.
## KEM
set(KYBER_MODES ${DEFAULT_KYBER_MODES} CACHE STRING "Selected mode(s) for Kyber algorithm")
set(ML_KEM_MODES ${DEFAULT_ML_KEM_MODES} CACHE STRING "Selected mode(s) for ML-KEM algorithm (FIPS 203)")
set(AIGIS_ENC_MODES ${DEFAULT_AIGIS_ENC_MODES} CACHE STRING "Selected mode(s) for Aigis-enc algorithm")
set(AIGIS_ENC_PLUS_MODES ${DEFAULT_AIGIS_ENC_PLUS_MODES} CACHE STRING "Selected mode(s) for Aigis-Enc+ algorithm")
set(NEV_MODES ${DEFAULT_NEV_MODES} CACHE STRING "Selected mode(s) for NEV algorithm")
set(QIMEN_PIKE_MODES ${DEFAULT_QIMEN_PIKE_MODES} CACHE STRING "Selected mode(s) for QIMEN-PIKE algorithm")
## KEX
set(NEV_AKE_MODES ${DEFAULT_NEV_AKE_MODES} CACHE STRING "Selected mode(s) for NEV-AKE algorithm")
## SIG
set(DILITHIUM_MODES ${DEFAULT_DILITHIUM_MODES} CACHE STRING "Selected mode(s) for Dilithium algorithm")
set(ML_DSA_MODES ${DEFAULT_ML_DSA_MODES} CACHE STRING "Selected mode(s) for ML-DSA algorithm (FIPS 204)")
set(AIGIS_SIG_MODES ${DEFAULT_AIGIS_SIG_MODES} CACHE STRING "Selected mode(s) for Aigis-sig algorithm")
set(AIGIS_SIG_PLUS_MODES ${DEFAULT_AIGIS_SIG_PLUS_MODES} CACHE STRING "Selected mode(s) for Aigis-Sig+ algorithm")
set(RESOLVED_ALPHA_MODES ${DEFAULT_RESOLVED_ALPHA_MODES} CACHE STRING "Selected mode(s) for ReSolveD-alpha algorithm")
set(SLH_DSA_MODES ${DEFAULT_SLH_DSA_MODES} CACHE STRING "Selected mode(s) for SLH-DSA (FIPS 205 / SPHINCS+) algorithm")
set(SLH_DSA_THASH ${DEFAULT_THASH} CACHE STRING "Selected thash mode(s) for SLH-DSA (FIPS 205 / SPHINCS+) algorithm")
set(SPHINCS_A_MODES ${DEFAULT_SPHINCS_A_MODES} CACHE STRING "Selected mode(s) for SPHINCS-Alpha algorithm")
set(SPHINCS_A_THASH ${DEFAULT_THASH} CACHE STRING "Selected thash mode(s) for SPHINCS-Alpha algorithm")

## KEM
option(ENABLE_KYBER "Enable Kyber" ON)
option(ENABLE_ML_KEM "Enable ML-KEM" ON)
option(ENABLE_AIGIS_ENC "Enable Aigis-enc" ON)
option(ENABLE_AIGIS_ENC_PLUS "Enable Aigis-Enc+ reference implementation" ON)
option(ENABLE_NEV "Enable NEV reference implementation" ON)
option(ENABLE_QIMEN_PIKE "Enable QIMEN-PIKE reference implementation" ON)
option(ENABLE_NEV_AKE "Enable NEV-AKE reference implementation" ON)
## SIG
option(ENABLE_DILITHIUM "Enable Dilithium" ON)
option(ENABLE_ML_DSA "Enable ML-DSA" ON)
option(ENABLE_AIGIS_SIG "Enable Aigis-sig" ON)
option(ENABLE_SLH_DSA "Enable SLH-DSA" ON)
option(ENABLE_SPHINCS_A "Enable SPHINCS-Alpha" ON)
option(ENABLE_AIGIS_SIG_PLUS "Enable Aigis-Sig+ reference implementation" ON)
option(ENABLE_RESOLVED_ALPHA "Enable ReSolveD-alpha reference implementation" ON)

if(
    NOT ENABLE_KYBER AND 
    NOT ENABLE_ML_KEM AND
    NOT ENABLE_AIGIS_ENC AND
    NOT ENABLE_AIGIS_ENC_PLUS AND
    NOT ENABLE_NEV AND
    NOT ENABLE_QIMEN_PIKE AND
    NOT ENABLE_NEV_AKE AND
    NOT ENABLE_DILITHIUM AND 
    NOT ENABLE_ML_DSA AND
    NOT ENABLE_AIGIS_SIG AND
    NOT ENABLE_AIGIS_SIG_PLUS AND
    NOT ENABLE_RESOLVED_ALPHA AND
    NOT ENABLE_SLH_DSA AND
    NOT ENABLE_SPHINCS_A)

    message(FATAL_ERROR "Enable at least one algorithm, or use the default configuration with all algorithms enabled.")
endif()

## Hash Function
#  Default uses SHAKE.
#  This hash selector does not apply to SLH_DSA and SPHINCS_A.
#  Change SLH_DSA_MODES and SPHINCS_A_MODES to select hash mode of SLH_DSA and SPHINCS_A.
option(USE_SHAKE "Use shake as hash component." ON)
option(USE_SM3 "Use sm3 as hash component." OFF)

if(USE_SM3)
    set(USE_SHAKE OFF)
endif()

if( 
    (USE_SHAKE AND USE_SM3) OR 
    ((NOT USE_SHAKE) AND (NOT USE_SM3)))
    message(FATAL_ERROR "Choose hash mode by -DUSE_SHAKE=ON or -DUSE_SM3=ON")
endif()

if(USE_SM3)
message(STATUS "Hash Component: SM3")
elseif(USE_SHAKE)
message(STATUS "Hash Component: SHAKE")
endif()

option(COMPILE_COMPONENT_LIBRARY "Compile each algorithm components into shared/static library." OFF)
option(ENABLE_TEST "Include correctness tests in pqmagic_test" ON)
option(ENABLE_BENCH "Build pqmagic_bench" ON)
option(ENABLE_KAT "Include saved KATs in pqmagic_test" ON)

# The newly imported reference implementations intentionally keep their
# upstream, parameter-generic source layout.  Some helpers are inactive for a
# particular parameter set, and the upstream internal functions do not all
# have standalone prototypes.  Keep the project's strict warnings everywhere
# else, while allowing those reference sources to build without warning noise.
if(MSVC)
    set(PQMAGIC_REFERENCE_WARNING_OPTIONS
        /wd4100 # unreferenced formal parameter
        /wd4189 # initialized but unreferenced local variable
        /wd4505 # unreferenced local function removed
    )
else()
    set(PQMAGIC_REFERENCE_WARNING_OPTIONS
        -Wno-missing-prototypes
        -Wno-strict-prototypes
        -Wno-unused-function
        -Wno-unused-variable
        -Wno-unused-parameter
        -Wno-unused-but-set-variable
        -Wno-unused-but-set-parameter
        -Wno-shadow
        -Wno-sign-compare
    )
    if(CMAKE_C_COMPILER_ID MATCHES "Clang")
        list(APPEND PQMAGIC_REFERENCE_WARNING_OPTIONS -Wno-newline-eof)
    endif()
endif()

if(COMPILE_COMPONENT_LIBRARY)
message(STATUS "Compile each algorithm components into shared/static library: ENABLED")
else()
message(STATUS "Compile each algorithm components into shared/static library: DISABLED")
endif()


if(CMAKE_SYSTEM_NAME STREQUAL "Windows")
    # Set global compile options
    if(CMAKE_C_COMPILER_ID STREQUAL "MSVC")
        # For MSVC, we can't directly use march=native equivalent
        # So we'll use a more flexible approach by checking CPU features
        include(CheckCCompilerFlag)
        
        # Try AVX512 first, then fallback to AVX2, then AVX
        if(CMAKE_C_COMPILER_VERSION VERSION_GREATER_EQUAL 19.10)  # MSVC 2017+
            check_c_compiler_flag("/arch:AVX512" HAS_AVX512)
            if(HAS_AVX512)
                add_compile_options(/arch:AVX512)
                message(STATUS "Using AVX512 instruction set")
            else()
                check_c_compiler_flag("/arch:AVX2" HAS_AVX2)
                if(HAS_AVX2)
                    add_compile_options(/arch:AVX2)
                    message(STATUS "Using AVX2 instruction set")
                else()
                    add_compile_options(/arch:AVX)
                    message(STATUS "Using AVX instruction set")
                endif()
            endif()
        else()
            # For older MSVC versions, default to AVX
            add_compile_options(/arch:AVX)
            message(STATUS "Using AVX instruction set (older MSVC version)")
        endif()
        
        # Add common optimization flags
        add_compile_options(/W4 /O2 /Oi /GL)
    elseif(CMAKE_C_COMPILER_ID STREQUAL "Clang")
        add_compile_options(
            -Wall -Wextra -Wpedantic -Wmissing-prototypes -Wredundant-decls -Wshadow
            -Wpointer-arith -fomit-frame-pointer -O3 -mtune=native
            -march=native -finline-functions
        )
    else()  # GCC
        add_compile_options(
            -Wall -Wextra -Wpedantic -Wmissing-prototypes -Wredundant-decls -Wshadow
            -Wpointer-arith -fomit-frame-pointer -O3 -mtune=native
            -march=native -finline-functions -z noexecstack
        )
    endif()
else()
    # Set global compile options
    add_compile_options(
        -Wall -Wextra -Wpedantic -Wmissing-prototypes -Wredundant-decls -Wshadow -fPIC
        -Wpointer-arith -Wa,--noexecstack -fomit-frame-pointer -O3 -mtune=native
        -march=native -finline-functions
    )
endif()

#################################
# Project library build setting #
#################################
# First get install dir.
set(INSTALL_DIR ${CMAKE_INSTALL_PREFIX} CACHE PATH "Installation directory")
# message(STATUS "Installation directory for PQMagic is: ${INSTALL_DIR}")
# Set install path
set(INSTALL_BIN_DIR ${INSTALL_DIR}/bin CACHE PATH "Executable installation directory")
set(INSTALL_LIB_DIR ${INSTALL_DIR}/lib CACHE PATH "Library installation directory")
set(INSTALL_INCLUDE_DIR ${INSTALL_DIR}/include CACHE PATH "Include installation directory")

# Show abs path for user.
get_filename_component(INSTALL_BIN_DIR_ABS ${INSTALL_BIN_DIR} ABSOLUTE)
get_filename_component(INSTALL_LIB_DIR_ABS ${INSTALL_LIB_DIR} ABSOLUTE)
get_filename_component(INSTALL_INCLUDE_DIR_ABS ${INSTALL_INCLUDE_DIR} ABSOLUTE)
message(STATUS "Installation executable path: ${INSTALL_BIN_DIR_ABS}")
message(STATUS "Installation library path: ${INSTALL_LIB_DIR_ABS}")
message(STATUS "Installation include path: ${INSTALL_INCLUDE_DIR_ABS}")

# Add subdir.
set(PQMAGIC_SHARED_LIB_NAME "${LIBRARY_PREFIX}pqmagic_${PQMAGIC_VERSION}${DYNAMIC_LIB_SUFFIX}")
set(PQMAGIC_STATIC_LIB_NAME "${LIBRARY_PREFIX}pqmagic_${PQMAGIC_VERSION}${STATIC_LIB_SUFFIX}")
if(CMAKE_SYSTEM_NAME STREQUAL "Windows")
set(PQMAGIC_SHARED_LIB_IMPORT_NAME "${LIBRARY_PREFIX}pqmagic_${PQMAGIC_VERSION}_import${STATIC_LIB_SUFFIX}")
endif()
set(SUPPORT_ALG_OBJECT_TARGET "")
set(PQMAGIC_EXTRA_OBJECT_TARGETS "")
set(PQMAGIC_EXTERNAL_LIBRARIES "")

include(cmake/PQMagicCLI.cmake)

add_subdirectory(hash/sm3) # Add sm3
add_subdirectory(hash/keccak) # Add fips202
add_subdirectory(utils)
## KEM
if(ENABLE_KYBER)
    message(STATUS "KYBER: ENABLED with mode ${KYBER_MODES}")
    add_subdirectory(kem/kyber/${PQMAGIC_VERSION})
else()
    message(STATUS "KYBER: DISABLED")
endif()
if(ENABLE_ML_KEM)
    message(STATUS "ML-KEM (FIPS 203): ENABLED with mode ${ML_KEM_MODES}")
    add_subdirectory(kem/ml_kem/${PQMAGIC_VERSION})
else()
    message(STATUS "ML-KEM (FIPS 203): DISABLED")
endif()
if(ENABLE_AIGIS_ENC)
    message(STATUS "AIGIS-ENC: ENABLED with mode ${AIGIS_ENC_MODES}")
    add_subdirectory(kem/aigis-enc/${PQMAGIC_VERSION})
else()
    message(STATUS "AIGIS-ENC: DISABLED")
endif()
if(ENABLE_AIGIS_ENC_PLUS)
    message(STATUS "AIGIS-ENC+: ENABLED (reference implementation) with mode ${AIGIS_ENC_PLUS_MODES}")
    add_subdirectory(kem/aigis-enc-plus/${PQMAGIC_VERSION})
else()
    message(STATUS "AIGIS-ENC+: DISABLED")
endif()
if(ENABLE_NEV)
    message(STATUS "NEV: ENABLED (reference implementation) with mode ${NEV_MODES}")
    add_subdirectory(kem/nev/${PQMAGIC_VERSION})
else()
    message(STATUS "NEV: DISABLED")
endif()
if(ENABLE_QIMEN_PIKE)
    message(STATUS "QIMEN-PIKE: ENABLED (reference implementation) with mode ${QIMEN_PIKE_MODES}")
    add_subdirectory(kem/qimen-pike/${PQMAGIC_VERSION})
else()
    message(STATUS "QIMEN-PIKE: DISABLED")
endif()
if(ENABLE_NEV_AKE)
    message(STATUS "NEV-AKE: ENABLED (reference implementation) with mode ${NEV_AKE_MODES}")
    add_subdirectory(kex/nev-ake/${PQMAGIC_VERSION})
else()
    message(STATUS "NEV-AKE: DISABLED")
endif()
## SIG
if(ENABLE_DILITHIUM)
    message(STATUS "DILITHIUM: ENABLED with mode ${DILITHIUM_MODES}")
    add_subdirectory(sig/dilithium/${PQMAGIC_VERSION})
else()
    message(STATUS "DILITHIUM: DISABLED")
endif()
if(ENABLE_ML_DSA)
    message(STATUS "ML-DSA (FIPS 204): ENABLED with mode ${ML_DSA_MODES}")
    add_subdirectory(sig/ml_dsa/${PQMAGIC_VERSION})
else()
    message(STATUS "ML-DSA (FIPS 204): DISABLED")
endif()
if(ENABLE_AIGIS_SIG)
    message(STATUS "AIGIS_SIG: ENABLED with mode ${AIGIS_SIG_MODES}")
    add_subdirectory(sig/aigis-sig/${PQMAGIC_VERSION})
else()
    message(STATUS "AIGIS_SIG: DISABLED")
endif()
if(ENABLE_AIGIS_SIG_PLUS)
    message(STATUS "AIGIS-SIG+: ENABLED (reference implementation) with mode ${AIGIS_SIG_PLUS_MODES}")
    add_subdirectory(sig/aigis-sig-plus/${PQMAGIC_VERSION})
else()
    message(STATUS "AIGIS-SIG+: DISABLED")
endif()
if(ENABLE_RESOLVED_ALPHA)
    message(STATUS "RESOLVED-ALPHA: ENABLED (reference implementation) with mode ${RESOLVED_ALPHA_MODES}")
    add_subdirectory(sig/resolved-alpha/${PQMAGIC_VERSION})
else()
    message(STATUS "RESOLVED-ALPHA: DISABLED")
endif()
if(ENABLE_SLH_DSA)
    message(STATUS "SLH-DSA (FIPS 205): ENABLED with mode ${SLH_DSA_MODES}")
    add_subdirectory(sig/slh_dsa/${PQMAGIC_VERSION})
else()
    message(STATUS "SLH_DSA (FIPS 205): DISABLED")
endif()
if(ENABLE_SPHINCS_A)
    message(STATUS "SPHINCS-Alpha: ENABLED with mode ${SPHINCS_A_MODES}")
    add_subdirectory(sig/sphincs-a/${PQMAGIC_VERSION})
else()
    message(STATUS "SPHINCS-Alpha: DISABLED")
endif()

# Common include dir.
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/include)
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/utils)
include_directories(${CMAKE_CURRENT_SOURCE_DIR})


# Add all support into one library.
add_library(
    pqmagic_target SHARED 
    ${SUPPORT_ALG_OBJECT_TARGET}
    ${PQMAGIC_EXTRA_OBJECT_TARGETS}
    $<TARGET_OBJECTS:randombytes>
    $<TARGET_OBJECTS:sm3>
    $<TARGET_OBJECTS:fips202>
)

target_link_libraries(pqmagic_target PRIVATE ${PQMAGIC_EXTERNAL_LIBRARIES})

add_library(
    pqmagic_static_target STATIC 
    ${SUPPORT_ALG_OBJECT_TARGET}
    ${PQMAGIC_EXTRA_OBJECT_TARGETS}
    $<TARGET_OBJECTS:randombytes>
    $<TARGET_OBJECTS:sm3>
    $<TARGET_OBJECTS:fips202>
)
target_link_libraries(pqmagic_static_target PUBLIC ${PQMAGIC_EXTERNAL_LIBRARIES})

# Set library name.
if(CMAKE_SYSTEM_NAME STREQUAL "Windows")

    # Windows has different rules.
    if(CMAKE_C_COMPILER_ID STREQUAL "Clang" OR CMAKE_C_COMPILER_ID STREQUAL "MSVC")
    # shared：libpqmagic.dll + libpqmagic.lib（import library）
    # static：libpqmagic_static.lib
    message(STATUS "For CLANG/MSVC Set prefix: ${LIBRARY_PREFIX}")
    set_target_properties(pqmagic_target PROPERTIES
        OUTPUT_NAME "${LIBRARY_PREFIX}pqmagic_${PQMAGIC_VERSION}"                     # DLL and import
        RUNTIME_OUTPUT_NAME "${LIBRARY_PREFIX}pqmagic_${PQMAGIC_VERSION}"             # DLL：pqmagic.dll
        ARCHIVE_OUTPUT_NAME "${LIBRARY_PREFIX}pqmagic_${PQMAGIC_VERSION}_import"      # import lib：pqmagic_import.lib
    )
    set_target_properties(pqmagic_static_target PROPERTIES
        OUTPUT_NAME "${LIBRARY_PREFIX}pqmagic_${PQMAGIC_VERSION}"              # static：pqmagic_static.lib
    )
    else() # gcc
    # shared：libpqmagic.dll + libpqmagic.dll.a（import library）
    # static：libpqmagic_static.a
    set_target_properties(pqmagic_target PROPERTIES
        OUTPUT_NAME "pqmagic_${PQMAGIC_VERSION}"                     # DLL and import
        RUNTIME_OUTPUT_NAME "pqmagic_${PQMAGIC_VERSION}"             # DLL：pqmagic.dll
        ARCHIVE_OUTPUT_NAME "pqmagic_${PQMAGIC_VERSION}_import"      # import lib：pqmagic_import.dll.a
    )
    set_target_properties(pqmagic_static_target PROPERTIES
        OUTPUT_NAME "pqmagic_${PQMAGIC_VERSION}"              # static：pqmagic_static.a
    )
    endif()
else()
    # Unix-like (macOS/Linux)
    # shared：libpqmagic.so/libpqmagic.dylib
    # static：libpqmagic_static.a
    set_target_properties(pqmagic_target PROPERTIES
        OUTPUT_NAME "pqmagic_${PQMAGIC_VERSION}"
    )
    set_target_properties(pqmagic_static_target PROPERTIES
        OUTPUT_NAME "pqmagic_${PQMAGIC_VERSION}"
    )
endif()

set_target_properties(pqmagic_target PROPERTIES
    VERSION ${PROJECT_VERSION}
    SOVERSION ${PROJECT_VERSION_MAJOR}
)

# Install the real library and its versioned linker/SONAME symlinks.
install(TARGETS pqmagic_target pqmagic_static_target
    LIBRARY DESTINATION ${INSTALL_LIB_DIR}
    ARCHIVE DESTINATION ${INSTALL_LIB_DIR}
    RUNTIME DESTINATION ${INSTALL_BIN_DIR})

# Custom install all executable target.
if(CMAKE_SYSTEM_NAME STREQUAL "Windows")
install(CODE 
    "
    message(STATUS \"Create soft link library for: ${INSTALL_LIB_DIR}/${PQMAGIC_STATIC_LIB_NAME}\")
    execute_process(COMMAND ${CMAKE_COMMAND} -E copy ${INSTALL_LIB_DIR}/${PQMAGIC_STATIC_LIB_NAME} ${INSTALL_LIB_DIR}/${LIBRARY_PREFIX}pqmagic${STATIC_LIB_SUFFIX})
    message(STATUS \"Create soft link library for: ${INSTALL_LIB_DIR}/${PQMAGIC_SHARED_LIB_NAME}\")
    execute_process(COMMAND ${CMAKE_COMMAND} -E copy ${INSTALL_LIB_DIR}/${PQMAGIC_SHARED_LIB_NAME} ${INSTALL_LIB_DIR}/${LIBRARY_PREFIX}pqmagic${DYNAMIC_LIB_SUFFIX})
    "
)
else()
install(CODE 
    "
    message(STATUS \"Create soft link library for: ${INSTALL_LIB_DIR}/${PQMAGIC_STATIC_LIB_NAME}\")
    execute_process(COMMAND ln -s ${INSTALL_LIB_DIR}/${PQMAGIC_STATIC_LIB_NAME} ${INSTALL_LIB_DIR}/${LIBRARY_PREFIX}pqmagic${STATIC_LIB_SUFFIX})
    message(STATUS \"Create soft link library for: ${INSTALL_LIB_DIR}/${PQMAGIC_SHARED_LIB_NAME}\")
    execute_process(COMMAND ln -s ${INSTALL_LIB_DIR}/${PQMAGIC_SHARED_LIB_NAME} ${INSTALL_LIB_DIR}/${LIBRARY_PREFIX}pqmagic${DYNAMIC_LIB_SUFFIX})
    "
)
endif()

###########################
# Add test binary for alg #
###########################
# Used for add test correctness binary
function(add_algorithm_test TARGET_NAME SOURCE_FILE ALG_NAME TYPE MODE)

    # Define other argument.
    set(options)
    set(oneValueArgs THASH MODE_NAMESPACE)
    set(multiValueArgs)

    # Parse argumanets
    cmake_parse_arguments(ADD_ALGO_TEST "${options}" "${oneValueArgs}" "${multiValueArgs}" ${ARGN})

    if(NOT ADD_ALGO_TEST_THASH)
        set(ADD_ALGO_TEST_THASH "")
    endif()
    if(NOT ADD_ALGO_TEST_MODE_NAMESPACE)
        set(ADD_ALGO_TEST_MODE_NAMESPACE "")
    endif()

    pqmagic_add_test_module(${TARGET_NAME} ${SOURCE_FILE})
    # target_link_libraries(${TARGET_NAME} PRIVATE pqmagic)  # use shared lib.
    target_link_libraries(${TARGET_NAME} PRIVATE pqmagic_static_target)  # use shared lib.
    add_dependencies(${TARGET_NAME} pqmagic_static_target)
    set_target_properties(${TARGET_NAME} PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}"
    )
    # Include dir for using lib.
    target_include_directories(${TARGET_NAME} PRIVATE 
        ${CMAKE_CURRENT_SOURCE_DIR}/${TYPE}/${ALG_NAME}/${PQMAGIC_VERSION}
    )

    if (ALG_NAME STREQUAL "aigis-sig")
        target_compile_definitions(${TARGET_NAME} PRIVATE 
            AIGIS_SIG_MODE=${MODE}
        )
    elseif (ALG_NAME STREQUAL "dilithium")
        target_compile_definitions(${TARGET_NAME} PRIVATE 
            DILITHIUM_MODE=${MODE}
        )
    elseif (ALG_NAME STREQUAL "ml_dsa")
        target_compile_definitions(${TARGET_NAME} PRIVATE 
            ML_DSA_MODE=${MODE}
        )
    elseif (ALG_NAME STREQUAL "kyber")
        target_compile_definitions(${TARGET_NAME} PRIVATE 
            KYBER_K=${MODE}
        )
    elseif (ALG_NAME STREQUAL "aigis-enc")
        target_compile_definitions(${TARGET_NAME} PRIVATE 
            AIGIS_ENC_MODE=${MODE}
        )
    elseif (ALG_NAME STREQUAL "ml_kem")
        target_compile_definitions(${TARGET_NAME} PRIVATE 
            ML_KEM_MODE=${MODE}
        )
    elseif (ALG_NAME STREQUAL "slh_dsa")
        target_compile_definitions(
            ${TARGET_NAME} PRIVATE
            SLH_DSA_MODE=${MODE} 
            THASH=${ADD_ALGO_TEST_THASH}
            SLH_DSA_HASH_MODE_NAMESPACE=${ADD_ALGO_TEST_MODE_NAMESPACE}
        )
    elseif (ALG_NAME STREQUAL "sphincs-a")
        target_compile_definitions(
            ${TARGET_NAME} PRIVATE
            SPHINCS_A_MODE=${MODE} 
            THASH=${ADD_ALGO_TEST_THASH}
            SPHINCS_A_HASH_MODE_NAMESPACE=${ADD_ALGO_TEST_MODE_NAMESPACE}
        )
    endif()
endfunction()

# KEM
if(ENABLE_KYBER)
    if(ENABLE_TEST)
        # Add Kyber test
        foreach(KYBER_MODE ${KYBER_MODES})
            add_algorithm_test(
                test_kyber_${KYBER_MODE}
                "${CMAKE_CURRENT_SOURCE_DIR}/kem/kyber/${PQMAGIC_VERSION}/test/test_kyber.c"
                kyber kem ${KYBER_MODE}
            )
        endforeach()
    endif()

endif()

if(ENABLE_ML_KEM)
    if(ENABLE_TEST)
        # Add Kyber test
        foreach(ML_KEM_MODE ${ML_KEM_MODES})
            add_algorithm_test(
                test_ml_kem_${ML_KEM_MODE}
                "${CMAKE_CURRENT_SOURCE_DIR}/kem/ml_kem/${PQMAGIC_VERSION}/test/test_ml_kem.c"
                ml_kem kem ${ML_KEM_MODE}
            )
        endforeach()
    endif()

endif()

if(ENABLE_AIGIS_ENC)
    if(ENABLE_TEST)
        # Add Aigis-enc test
        foreach(AIGIS_ENC_MODE ${AIGIS_ENC_MODES})
            add_algorithm_test(
                test_aigis_enc_${AIGIS_ENC_MODE}
                "${CMAKE_CURRENT_SOURCE_DIR}/kem/aigis-enc/${PQMAGIC_VERSION}/test/test_aigis_enc.c"
                aigis-enc kem ${AIGIS_ENC_MODE}
            )
        endforeach()
    endif()

endif()

# SIG
if(ENABLE_DILITHIUM)
    if(ENABLE_TEST)
        # Add Dilithium test
        foreach(DILITHIUM_MODE ${DILITHIUM_MODES})
            add_algorithm_test(
                test_dilithium_${DILITHIUM_MODE}
                "${CMAKE_CURRENT_SOURCE_DIR}/sig/dilithium/${PQMAGIC_VERSION}/test/test_dilithium.c"
                dilithium sig ${DILITHIUM_MODE}
            )
        endforeach()
    endif()

endif()

if(ENABLE_ML_DSA)
    if(ENABLE_TEST)
        # Add Dilithium test
        foreach(ML_DSA_MODE ${ML_DSA_MODES})
            add_algorithm_test(
                test_ml_dsa_${ML_DSA_MODE}
                "${CMAKE_CURRENT_SOURCE_DIR}/sig/ml_dsa/${PQMAGIC_VERSION}/test/test_ml_dsa.c"
                ml_dsa sig ${ML_DSA_MODE}
            )
        endforeach()
    endif()

endif()

if(ENABLE_AIGIS_SIG)
    if(ENABLE_TEST)
        # Add Aigis-sig test
        foreach(AIGIS_SIG_MODE ${AIGIS_SIG_MODES})
            add_algorithm_test(
                test_aigis_sig_${AIGIS_SIG_MODE}
                "${CMAKE_CURRENT_SOURCE_DIR}/sig/aigis-sig/${PQMAGIC_VERSION}/test/test_aigis.c"
                aigis-sig sig ${AIGIS_SIG_MODE}
            )
        endforeach()
    endif()

endif()

if(ENABLE_SLH_DSA)
    if(ENABLE_TEST)
        # Add SLH-DSA test
        foreach(SLH_DSA_MODE ${SLH_DSA_MODES})
            set(MODE_NAMESPACE ${SLH_DSA_MODE})
            string(REPLACE "-" "_" MODE_NAMESPACE "${MODE_NAMESPACE}")
            string(REPLACE "slh_dsa_" "" MODE_NAMESPACE "${MODE_NAMESPACE}")

            if(PQMAGIC_VERSION STREQUAL "adv")
                message(FATAL_ERROR "Open Source Version Only Support PQMagic-std. Please set PQMAGIC_VERSION as \"std\" or contact as for further high performance support.")
            else()
                set(DIR_STR "${CMAKE_CURRENT_SOURCE_DIR}/sig/slh_dsa/${PQMAGIC_VERSION}/test/test_spx.c")
            endif()

            foreach(THASH ${SLH_DSA_THASH})
                add_algorithm_test(
                    test_slh_dsa_${MODE_NAMESPACE}_${THASH}
                    ${DIR_STR}
                    slh_dsa sig ${SLH_DSA_MODE} 
                    THASH ${THASH} MODE_NAMESPACE ${MODE_NAMESPACE}
                )
            endforeach()
        endforeach()
    endif()

endif()

if(ENABLE_SPHINCS_A)
    if(ENABLE_TEST)
        # Add SPHINCS-Alpha test
        foreach(SPHINCS_A_MODE ${SPHINCS_A_MODES})
            set(MODE_NAMESPACE ${SPHINCS_A_MODE})
            string(REPLACE "-" "_" MODE_NAMESPACE "${MODE_NAMESPACE}")
            string(REPLACE "sphincs_a_" "" MODE_NAMESPACE "${MODE_NAMESPACE}")

            if(PQMAGIC_VERSION STREQUAL "adv")
                message(FATAL_ERROR "Open Source Version Only Support PQMagic-std. Please set PQMAGIC_VERSION as \"std\" or contact as for further high performance support.")
            else()
                set(DIR_STR "${CMAKE_CURRENT_SOURCE_DIR}/sig/sphincs-a/${PQMAGIC_VERSION}/test/test_spx_a.c")
            endif()

            foreach(THASH ${SPHINCS_A_THASH})
                add_algorithm_test(
                    test_sphincs_a_${MODE_NAMESPACE}_${THASH}
                    ${DIR_STR}
                    sphincs-a sig ${SPHINCS_A_MODE} 
                    THASH ${THASH} MODE_NAMESPACE ${MODE_NAMESPACE}
                )
            endforeach()
        endforeach()
    endif()

endif()


pqmagic_finish_cli()

# Install pqmagic api
install(FILES
    include/pqmagic_api.h
    DESTINATION ${INSTALL_INCLUDE_DIR})

#########################
# Define clean all rule.#
#########################
add_custom_target(clean-all
    COMMAND ${CMAKE_COMMAND} -P ${CMAKE_BINARY_DIR}/cmake_clean_install.cmake
    COMMAND ${CMAKE_COMMAND} -P ${CMAKE_BINARY_DIR}/cmake_clean_target.cmake
    COMMENT "Cleaning build files and installed files..."
)

# Gen rules for removing installed stuff.
file(WRITE ${CMAKE_BINARY_DIR}/cmake_clean_install.cmake
    "if(EXISTS ${INSTALL_DIR})\n"
    "    message(STATUS \"Removing installed files from ${INSTALL_DIR}...\")\n"
    "    execute_process(COMMAND ${CMAKE_COMMAND} -E remove_directory ${INSTALL_DIR}/bin)\n"
    "    execute_process(COMMAND ${CMAKE_COMMAND} -E remove_directory ${INSTALL_DIR}/lib)\n"
    "    execute_process(COMMAND ${CMAKE_COMMAND} -E remove_directory ${INSTALL_DIR}/include)\n"
    "endif()\n"
    "message(STATUS \"Installed files removed.\")\n"
)

# Gen build target clean rules.
file(WRITE ${CMAKE_BINARY_DIR}/cmake_clean_target.cmake
    "message(STATUS \"Removing build files...\")\n"
    "execute_process(COMMAND ${CMAKE_COMMAND} --build ${CMAKE_BINARY_DIR} --target clean)\n"
    "file(GLOB_RECURSE SO_FILES \"./*.so\")\n"
    "file(GLOB_RECURSE A_FILES \"./*.a\")\n"
    "file(GLOB_RECURSE MRI_FILES \"./*.mri\")\n"
    "message(STATUS \"Removing shared library files...\")\n"
    "foreach(FILE \${SO_FILES})\n"
    "   file(REMOVE \${FILE})\n"
    "endforeach()\n"
    "message(STATUS \"Shared library files removed.\")\n"
    "message(STATUS \"Removing static library files...\")\n"
    "foreach(FILE \${A_FILES})\n"
    "   file(REMOVE \${FILE})\n"
    "endforeach()\n"
    "message(STATUS \"Static library files removed.\")\n"
    # "message(STATUS \"Removing .mri files...\")\n"
    # "foreach(FILE \${MRI_FILES})\n"
    # "   file(REMOVE \${FILE})\n"
    # "endforeach()\n"
    # "message(STATUS \".mri files removed.\")\n"
    "message(STATUS \"Build files removed.\")\n"
    "\n"
    "if(EXISTS ${INSTALL_BIN_DIR})\n"
    "    message(STATUS \"Removing files from ${INSTALL_BIN_DIR}...\")\n"
    "    file(GLOB BIN_FILES ${INSTALL_BIN_DIR}/*)\n"
    "    foreach(FILE \${BIN_FILES})\n"
    "        message(STATUS \"\tRemove \${FILE}.\")\n"
    "        file(REMOVE \${FILE})\n"
    "    endforeach()\n"
    "    message(STATUS \"Files removed from ${INSTALL_BIN_DIR}.\")\n"
    "endif()\n"
)

