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

add_executable(pike_test_gf_${SVARIANT_LOWER}_fp ${GFX_DIR}/test/test_fp.c ${GFX_DIR}/test/test_utils.c ${GFX_DIR}/test/sha3.c)
target_link_libraries(pike_test_gf_${SVARIANT_LOWER}_fp ${LIB_GF_${SVARIANT_UPPER}})
target_include_directories(pike_test_gf_${SVARIANT_LOWER}_fp PRIVATE ${INC_GF} ${INC_COMMON} ${INC_PRECOMP_${SVARIANT_UPPER}} ${INC_PUBLIC})
add_test(pike_test_gf_${SVARIANT_LOWER}_fp pike_test_gf_${SVARIANT_LOWER}_fp test ${PIKE_TEST_REPS})

add_executable(pike_test_gf_${SVARIANT_LOWER}_fp2 ${GFX_DIR}/test/test_fp2.c ${GFX_DIR}/test/test_utils.c ${GFX_DIR}/test/sha3.c)
target_link_libraries(pike_test_gf_${SVARIANT_LOWER}_fp2 ${LIB_GF_${SVARIANT_UPPER}})
target_include_directories(pike_test_gf_${SVARIANT_LOWER}_fp2 PRIVATE ${INC_GF} ${INC_COMMON} ${INC_PRECOMP_${SVARIANT_UPPER}} ${INC_PUBLIC})
add_test(pike_test_gf_${SVARIANT_LOWER}_fp2 pike_test_gf_${SVARIANT_LOWER}_fp2 test ${PIKE_TEST_REPS})
