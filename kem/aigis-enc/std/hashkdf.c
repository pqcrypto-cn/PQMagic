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

#include "hashkdf.h"
#include "sm3kdf.h"

void kdf128(uint8_t *out, int outlen, const uint8_t *in, int inlen)
{
#ifdef USE_SHAKE
	shake128(out, outlen, in, inlen);
#else
	sm3kdf(out, outlen, in, inlen);
#endif
}

void kdf256(uint8_t *out, int outlen, const uint8_t *in, int inlen)
{
#ifdef USE_SHAKE
	shake256(out, outlen, in, inlen);
#else
	sm3kdf(out, outlen, in, inlen);
#endif
}

void hash256(uint8_t *out, const uint8_t *in, int inlen)
{
#ifdef USE_SHAKE
	sha3_256(out, in, inlen);
#else
	sm3kdf(out, 32, in, inlen);
#endif
}

void hash512(uint8_t *out, const uint8_t *in, int inlen)
{
#ifdef USE_SHAKE
	sha3_512(out, in, inlen);
#else
	sm3kdf(out, 64, in, inlen);
#endif
}

void hash1024(uint8_t *out, const uint8_t *in, int inlen)
{
#ifdef USE_SHAKE
	sha3_1024(out, in, inlen);
#else
	sm3kdf(out, 128, in, inlen);
#endif
}
void kdf128_absorb(kdfstate * state, const uint8_t *input, int inlen)
{
#ifdef USE_SHAKE
	shake128_absorb_once(state, input, inlen);
#else
	sm3kdf_absorb(state, input, inlen);
#endif
}
void kdf128_squeezeblocks(uint8_t *output, int nblocks, kdfstate * state)
{
#ifdef USE_SHAKE
	shake128_squeezeblocks(output, nblocks, state);
#else
	sm3kdf_squeezeblocks(output, nblocks, state);
#endif
}
