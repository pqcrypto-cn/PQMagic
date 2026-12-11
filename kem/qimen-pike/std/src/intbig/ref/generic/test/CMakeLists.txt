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

# add_executable(pike_test_intbig test_intbig.c)
# target_link_libraries(pike_test_intbig ${LIB_INTBIG} ${GMP} pike_common_sys)
# target_include_directories(pike_test_intbig PRIVATE ../include ${INC_PUBLIC} ${INC_COMMON})

# # MSAN and GMP lead to false positives, see
# # https://gmplib.org/list-archives/gmp-bugs/2019-March/004529.html
# if(NOT CMAKE_BUILD_TYPE STREQUAL "MSAN")
#     add_test(pike_test_intbig sqisign_test_intbig ${SQISIGN_TEST_REPS} 256)
# endif()