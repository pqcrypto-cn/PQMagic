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

set(SOURCE_FILES_INTBIG_GENERIC_REF
    intbig.c
)

add_library(${LIB_INTBIG} ${SOURCE_FILES_INTBIG_GENERIC_REF})
target_include_directories(${LIB_INTBIG} PRIVATE common ${INC_PUBLIC} ${INC_COMMON} include gmp)
# target_link_libraries(${LIB_INTBIG} PRIVATE ${GMP} pike_common_sys lib_precomp lib_hd lib_ec lib_gf)
target_compile_options(${LIB_INTBIG} PRIVATE ${C_OPT_FLAGS})

add_subdirectory(test)
