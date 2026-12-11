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

#ifndef _SM3_KDF_H_
#define _SM3_KDF_H_

#include <stdint.h>
#include "params.h"
#include "include/sm3_extended.h"

#define SM3_KDF_RATE	32

typedef struct {
	uint8_t buf[512];
	unsigned int len;
	unsigned int cnt;
} sm3kdf_ctx;

#define sm3kdf_absorb AIGIS_ENC_NAMESPACE(sm3kdf_absorb)
void sm3kdf_absorb(sm3kdf_ctx* state, const uint8_t* input, unsigned long long inlen);

#define sm3kdf_squeezeblocks AIGIS_ENC_NAMESPACE(sm3kdf_squeezeblocks)
void sm3kdf_squeezeblocks(uint8_t* out, unsigned long long nblocks, sm3kdf_ctx* state);

// void sm3kdf(uint8_t* output, unsigned long long outlen, const uint8_t* input, unsigned long long inlen);
#define sm3kdf sm3_extended

#endif // !_SM3_KDF_H_
