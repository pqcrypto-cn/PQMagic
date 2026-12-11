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

#ifndef SM3_HASH_H
#define SM3_HASH_H

#include <stddef.h>
#include <stdint.h>
#include "params.h"
#include "sm3_extended.h"

#define FIPS202_NAMESPACE(s) ML_KEM_NAMESPACE(_fips202##s)

#define SHAKE128_RATE 168
#define SHAKE256_RATE 136
#define SHA3_256_RATE 136
#define SHA3_512_RATE 72

#define sm3_256 FIPS202_NAMESPACE(_sm3_256)
void sm3_256(uint8_t h[32], const uint8_t *in, size_t inlen);
#define sm3_512 FIPS202_NAMESPACE(_sm3_512)
void sm3_512(uint8_t *h, const uint8_t *in, size_t inlen);

#endif
