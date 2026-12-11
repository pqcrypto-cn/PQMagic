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

add_executable(pike-test_${SVARIANT_LOWER} ${PIKEX_DIR}/test/pike-test.c)
target_include_directories(pike-test_${SVARIANT_LOWER} PRIVATE ${INC_PIKE} ${INC_PIKE_${SVARIANT_UPPER}} ${INC_EC} ${INC_GF} ${INC_COMMON} ${INC_PRECOMP_${SVARIANT_UPPER}} ${INC_PUBLIC})
target_link_libraries(pike-test_${SVARIANT_LOWER} ${LIB_PIKE_${SVARIANT_UPPER}} ${LIB_ID2ISO_${SVARIANT_UPPER}} ${LIB_HD_${SVARIANT_UPPER}} ${LIB_INTBIG} ${GMP} pike_common_sys)
target_compile_definitions(pike-test_${SVARIANT_LOWER} PRIVATE PIKE_SHARED_SECRET_BYTES=64)

add_executable(pike-kem-test_${SVARIANT_LOWER} ${PIKEX_DIR}/test/pike-kem-test.c)
target_include_directories(pike-kem-test_${SVARIANT_LOWER} PRIVATE ${INC_PIKE} ${INC_PIKE_${SVARIANT_UPPER}} ${INC_EC} ${INC_GF} ${INC_COMMON} ${INC_PRECOMP_${SVARIANT_UPPER}} ${INC_PUBLIC})
target_link_libraries(pike-kem-test_${SVARIANT_LOWER} ${LIB_PIKE_${SVARIANT_UPPER}} ${LIB_ID2ISO_${SVARIANT_UPPER}} ${LIB_HD_${SVARIANT_UPPER}} ${LIB_INTBIG} ${GMP} pike_common_sys)
target_compile_definitions(pike-kem-test_${SVARIANT_LOWER} PRIVATE PIKE_SHARED_SECRET_BYTES=64)

add_test(pike-test_${SVARIANT_LOWER} pike-test_${SVARIANT_LOWER} 100)
add_test(pike-kem-test_${SVARIANT_LOWER} pike-kem-test_${SVARIANT_LOWER} 100)
