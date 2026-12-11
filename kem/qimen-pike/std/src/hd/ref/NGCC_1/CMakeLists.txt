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

set(SOURCE_FILES_HD_GENERIC_REF
    ${HDX_DIR}/hd.c
    ${HDX_DIR}/theta_structure.c 
    ${HDX_DIR}/theta_isogenies.c 
)

add_library(${LIB_HD_${SVARIANT_UPPER}} ${SOURCE_FILES_HD_GENERIC_REF})
target_include_directories(${LIB_HD_${SVARIANT_UPPER}} PRIVATE ${INC_INTBIG} ${INC_PRECOMP_${SVARIANT_UPPER}} ${INC_PUBLIC} ${INC_GF} ${INC_GF_${SVARIANT_UPPER}} ${INC_COMMON} ${INC_EC} ${INC_HD})
target_link_libraries(${LIB_HD_${SVARIANT_UPPER}} ${LIB_INTBIG_${SVARIANT_UPPER}} ${LIB_EC_${SVARIANT_UPPER}})
target_compile_options(${LIB_HD_${SVARIANT_UPPER}} PRIVATE ${C_OPT_FLAGS})

add_subdirectory(test)