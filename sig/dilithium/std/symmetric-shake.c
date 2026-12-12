/*
 * Modified by PQMagic Dev Team:
 *   - Adapt the local declarations or calls for shake128_stream_init, shake256_stream_init.
 *
 * Original: pq-crystals/dilithium (https://github.com/pq-crystals/dilithium),
 * ref/symmetric-shake.c.
 * Upstream license: Public Domain (CC0) OR Apache-2.0 OR GPL-2.0.
 * See https://github.com/pq-crystals/dilithium/blob/master/LICENSE
 */

#include <stdint.h>
#include "params.h"
#include "symmetric.h"

void shake128_stream_init(keccak_state *state, const uint8_t seed[SEEDBYTES], uint16_t nonce)
{
  uint8_t t[2];
  t[0] = nonce;
  t[1] = nonce >> 8;

  shake128_init(state);
  shake128_absorb(state, seed, SEEDBYTES);
  shake128_absorb(state, t, 2);
  shake128_finalize(state);
}

void shake256_stream_init(keccak_state *state, const uint8_t seed[CRHBYTES], uint16_t nonce)
{
  uint8_t t[2];
  t[0] = nonce;
  t[1] = nonce >> 8;

  shake256_init(state);
  shake256_absorb(state, seed, CRHBYTES);
  shake256_absorb(state, t, 2);
  shake256_finalize(state);
}
