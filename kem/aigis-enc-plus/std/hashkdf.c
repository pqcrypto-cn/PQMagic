/*
 * Modified by PQMagic Dev Team:
 *   - 2026-11: Align the ICCS expansion stream and its callers with the submitted construction. (45a9ae2)
 *   - 2026-11: Integrate shared streaming XOF state and update the hash/KDF interface. (6c7f559)
 *
 * Original: aigis-enc-plus NGCC submission reference implementation,
 * imported into PQMagic in commit 00cca23.
 * No explicit license for this file was identified in the imported
 * submission. This modification notice does not assign a new license.
 */

#include <stddef.h>
#include "hashkdf.h"
#include "sm3kdf.h"
#include "kat_test/auxfunc.h"



void kdf128(uint8_t *out, size_t outlen, uint8_t *in, size_t inlen)
{
#ifdef USE_SM3
	sm3kdf(out, outlen, in, inlen);
#elif defined(USE_NICCS_API)
	pseudoXOF((uint64_t)outlen * 8, in, (uint64_t)inlen * 8, out);
#elif defined(USE_SHA3)
	shake128(out, outlen, in, inlen);
#endif
}

void kdf256(uint8_t *out, size_t outlen, uint8_t *in, size_t inlen)
{
#ifdef USE_SM3
	sm3kdf(out, outlen, in, inlen);
#elif defined(USE_NICCS_API)
	pseudoXOF((uint64_t)outlen * 8, in, (uint64_t)inlen * 8, out);
#elif defined(USE_SHA3)
	shake256(out, outlen, in, inlen);
#else
	//uint8_t nounce[12] = { 0 };
	//nounce[0] = in[32];
	aes256ctr_prf(out, outlen, in, in[32]);
#endif
}

void kdf512(uint8_t* out, size_t outlen, uint8_t* in, size_t inlen)
{
#ifdef USE_SM3
	sm3kdf(out, outlen, in, inlen);
#elif defined(USE_NICCS_API)
	pseudoXOF((uint64_t)outlen * 8, in, (uint64_t)inlen * 8, out);
#elif defined(USE_SHA3)
	shake512(out, outlen, in, inlen);
#else
	aes256ctr_prf(out, outlen, in, in[32]);
#endif
}

void hash128(uint8_t* out, uint8_t* in, size_t inlen)
{
#ifdef USE_SM3
	sm3kdf(out, 16, in, inlen);
#elif defined(USE_NICCS_API)
	pseudoXOF(128, in, (uint64_t)inlen * 8, out);
#else
	sha3_128(out, in, inlen);
#endif
}

void hash256(uint8_t *out, uint8_t *in, size_t inlen)
{
#ifdef USE_SM3
	sm3kdf(out, 32, in, inlen);
#elif defined(USE_NICCS_API)
	sm3hash(256, in, (uint64_t)inlen * 8, out);
#else
	sha3_256(out, in, inlen);
#endif
}

void hash512(uint8_t *out, uint8_t *in, size_t inlen)
{
#ifdef USE_SM3
	sm3kdf(out, 64, in, inlen);
#elif defined(USE_NICCS_API)
	pseudohash(512, in, (uint64_t)inlen * 8, out);
#else
	sha3_512(out, in, inlen);
#endif
}

void hash1024(uint8_t* out, uint8_t* in, size_t inlen)
{
#ifdef USE_SM3
	sm3kdf(out, 128, in, inlen);
#elif defined(USE_NICCS_API)
	pseudohash(1024, in, (uint64_t)inlen * 8, out);
#else
	sha3_1024(out, in, inlen);
#endif
}

#ifdef USE_NICCS_API
void kdf_init(kdfstate* state, const uint8_t* input, size_t inlen) {
	/* PQMagic ICCS KDF: SM3(input || counter_be32), counter starts at 1. */
	hash_init(state, 256);
	hash_update(state, input, inlen);
}

void kdf_squeezeblocks(uint8_t* output, int nblocks, kdfstate* state)
{
	if (nblocks < 0 || (size_t)nblocks > SIZE_MAX / 32) abort();
	hash_squeeze(state, output, (size_t)nblocks * 32);
}
#endif

void kdf128_absorb(kdfstate* state, const uint8_t* input, size_t inlen)
{
#ifdef USE_SM3
	sm3kdf_absorb(state, input, inlen);
#elif  defined(USE_SHA3)
	shake128_absorb(*state, input, inlen);
#endif
}

void kdf128_squeezeblocks(uint8_t* output, int nblocks, kdfstate* state)
{
#ifdef USE_SM3
	sm3kdf_squeezeblocks(output, nblocks, state);
#elif  defined(USE_SHA3)
	shake128_squeezeblocks(output, nblocks, *state); 
#endif
}

void kdf256_absorb(kdfstate * state, const uint8_t *input, size_t inlen)
{
#ifdef USE_SM3
	sm3kdf_absorb(state, input, inlen);
#elif  defined(USE_SHA3)
	shake256_absorb(*state, input, inlen);
#endif
}
void kdf256_squeezeblocks(uint8_t *output, int nblocks, kdfstate * state)
{
#ifdef USE_SM3
	sm3kdf_squeezeblocks(output, nblocks, state);
#elif  defined(USE_SHA3)
	shake256_squeezeblocks(output, nblocks, *state);
#endif
}

void kdf512_absorb(kdfstate* state, const uint8_t* input, size_t inlen)
{
#ifdef USE_SM3
	sm3kdf_absorb(state, input, inlen);
#elif  defined(USE_SHA3)
	shake512_absorb(*state, input, inlen);
#endif
}
void kdf512_squeezeblocks(uint8_t* output, int nblocks, kdfstate* state)
{
#ifdef USE_SM3
	sm3kdf_squeezeblocks(output, nblocks, state);
#elif  defined(USE_SHA3)
	shake512_squeezeblocks(output, nblocks, *state);
#endif
}