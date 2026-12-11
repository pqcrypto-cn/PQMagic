/*
* Copyright (c) 2017-2026 PQMagic Dev Team
*
* Licensed under the Apache License, Version 2.0 (the "License");
* you may not use this file except in compliance with the License.
* You may obtain a copy of the License at
*
* http://www.apache.org/licenses/LICENSE-2.0
*
* Unless required by applicable law or agreed to in writing, software
* distributed under the License is distributed on an "AS IS" BASIS,
* WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
* See the License for the specific language governing permissions and
* limitations under the License.
*/

#ifndef SPX_SM3_H
#define SPX_SM3_H

#include <stddef.h>
#include <stdint.h>
#include "params.h"
#include "include/sm3_extended.h"
#include "include/pqmagic_hash.h"

#define SPX_SM3_BLOCK_BYTES SM3_BLOCK_SIZE
#define SPX_SM3_OUTPUT_BYTES SM3_DIGEST_LENGTH  /* This does not necessarily equal SPX_N */

#if SPX_SM3_OUTPUT_BYTES < SPX_N
    #error Linking against SM3 with N larger than 32 bytes is not supported
#endif

#define SPX_SM3_ADDR_BYTES 22

#endif
