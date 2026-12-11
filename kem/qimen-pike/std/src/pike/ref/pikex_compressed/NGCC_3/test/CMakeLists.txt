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

set(PIKEX_COMPRESSED_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../..)

add_executable(pike-compressed-test_${SVARIANT_LOWER} ${PIKEX_COMPRESSED_DIR}/test/pike-compressed-test.c)
target_include_directories(pike-compressed-test_${SVARIANT_LOWER} PRIVATE
    ${PIKEX_COMPRESSED_DIR}/include
    ${INC_PIKE} ${INC_PIKE_${SVARIANT_UPPER}}
    ${INC_EC} ${INC_GF} ${INC_COMMON}
    ${INC_PRECOMP_${SVARIANT_UPPER}} ${INC_PUBLIC})
target_link_libraries(pike-compressed-test_${SVARIANT_LOWER}
    ${LIB_PIKE_${SVARIANT_UPPER}}_compressed
    ${LIB_ID2ISO_${SVARIANT_UPPER}} ${LIB_HD_${SVARIANT_UPPER}}
    ${LIB_INTBIG} ${GMP} pike_common_sys)
target_compile_definitions(pike-compressed-test_${SVARIANT_LOWER} PRIVATE PIKE_COMPRESSED_SHARED_SECRET_BYTES=64)

add_executable(pike-compressed-kem-test_${SVARIANT_LOWER} ${PIKEX_COMPRESSED_DIR}/test/pike-compressed-kem-test.c)
target_include_directories(pike-compressed-kem-test_${SVARIANT_LOWER} PRIVATE
    ${PIKEX_COMPRESSED_DIR}/include
    ${INC_PIKE} ${INC_PIKE_${SVARIANT_UPPER}}
    ${INC_EC} ${INC_GF} ${INC_COMMON}
    ${INC_PRECOMP_${SVARIANT_UPPER}} ${INC_PUBLIC})
target_link_libraries(pike-compressed-kem-test_${SVARIANT_LOWER}
    ${LIB_PIKE_${SVARIANT_UPPER}}_compressed
    ${LIB_ID2ISO_${SVARIANT_UPPER}} ${LIB_HD_${SVARIANT_UPPER}}
    ${LIB_INTBIG} ${GMP} pike_common_sys)
target_compile_definitions(pike-compressed-kem-test_${SVARIANT_LOWER} PRIVATE PIKE_COMPRESSED_SHARED_SECRET_BYTES=64)

if(ENABLE_TESTS)
    add_test(pike-compressed-test_${SVARIANT_LOWER} pike-compressed-test_${SVARIANT_LOWER} 100)
    add_test(pike-compressed-kem-test_${SVARIANT_LOWER} pike-compressed-kem-test_${SVARIANT_LOWER} 100)
endif()
