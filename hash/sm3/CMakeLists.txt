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

cmake_minimum_required(VERSION 3.10)

set(CMAKE_PROJECT_ROOT ${CMAKE_CURRENT_SOURCE_DIR}/../..)

# include path
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/x86-64/include ${CMAKE_PROJECT_ROOT})

# add source code.
set(SM3_SOURCES
    ${CMAKE_CURRENT_SOURCE_DIR}/x86-64/sm3.c
    ${CMAKE_CURRENT_SOURCE_DIR}/sm3_extended.c
    ${CMAKE_CURRENT_SOURCE_DIR}/mgf_sm3.c
)

# Set sm3 object.
add_library(sm3 OBJECT ${SM3_SOURCES})
