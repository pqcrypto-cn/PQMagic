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

set(PIKEX_COMPRESSED_DIR ${CMAKE_CURRENT_SOURCE_DIR}/..)

add_library(${LIB_PIKE_${SVARIANT_UPPER}}_compressed ${PIKEX_COMPRESSED_DIR}/pike_compressed.c)
target_include_directories(${LIB_PIKE_${SVARIANT_UPPER}}_compressed PRIVATE
    ${PIKEX_COMPRESSED_DIR}/include
    ${INC_GF} ${INC_COMMON} ${INC_PRECOMP_${SVARIANT_UPPER}}
    ${INC_HD} ${INC_EC} ${INC_INTBIG} ${INC_PUBLIC}
    ${INC_QUATERNION} ${INC_KLPT} ${INC_ID2ISO}
    ${INC_PIKE} ${INC_PIKE_${SVARIANT_UPPER}})
target_link_libraries(${LIB_PIKE_${SVARIANT_UPPER}}_compressed PRIVATE
    ${LIB_EC_${SVARIANT_UPPER}} ${LIB_HD_${SVARIANT_UPPER}}
    ${LIB_INTBIG} ${LIB_KLPT_${SVARIANT_UPPER}}
    ${LIB_QUATERNION} ${LIB_ID2ISO_${SVARIANT_UPPER}})
target_compile_options(${LIB_PIKE_${SVARIANT_UPPER}}_compressed PRIVATE ${C_OPT_FLAGS})
target_compile_definitions(${LIB_PIKE_${SVARIANT_UPPER}}_compressed PUBLIC PIKE_COMPRESSED_SHARED_SECRET_BYTES=64)

add_subdirectory(test)
