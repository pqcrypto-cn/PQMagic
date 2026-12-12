/*
 * Modified by PQMagic Dev Team:
 *   - Adapt parameter selection and exported symbol namespaces for PQMagic.
 *   - Integrate SM3/SHAKE backend selection and the corresponding hash calls.
 *   - Adjust includes to the PQMagic shared hash, utility or configuration headers.
 *
 * Original: pq-crystals/dilithium (https://github.com/pq-crystals/dilithium),
 * ref/symmetric.h.
 * Upstream license: Public Domain (CC0) OR Apache-2.0 OR GPL-2.0.
 * See https://github.com/pq-crystals/dilithium/blob/master/LICENSE
 */

#ifndef SYMMETRIC_H
#define SYMMETRIC_H

#include <stdint.h>
#include "params.h"

#ifdef USE_SHAKE
#include "hash/keccak/fips202.h"

typedef keccak_state stream128_state;
typedef keccak_state stream256_state;

#define shake128_stream_init ML_DSA_NAMESPACE(shake128_stream_init)
void shake128_stream_init(keccak_state *state,
                                    const uint8_t seed[SEEDBYTES],
                                    uint16_t nonce);

#define shake256_stream_init ML_DSA_NAMESPACE(shake256_stream_init)
void shake256_stream_init(keccak_state *state,
                                    const uint8_t seed[CRHBYTES],
                                    uint16_t nonce);

#define STREAM128_BLOCKBYTES SHAKE128_RATE
#define STREAM256_BLOCKBYTES SHAKE256_RATE

#define stream128_init(STATE, SEED, NONCE) \
        shake128_stream_init(STATE, SEED, NONCE)
#define stream128_squeezeblocks(OUT, OUTBLOCKS, STATE) \
        shake128_squeezeblocks(OUT, OUTBLOCKS, STATE)
#define stream256_init(STATE, SEED, NONCE) \
        shake256_stream_init(STATE, SEED, NONCE)
#define stream256_squeezeblocks(OUT, OUTBLOCKS, STATE) \
        shake256_squeezeblocks(OUT, OUTBLOCKS, STATE)

#else
#include "fips202.h"
#endif

#define STREAM128_BLOCKBYTES SHAKE128_RATE
#define STREAM256_BLOCKBYTES SHAKE256_RATE

#endif
