/*
 * Modified by PQMagic Dev Team:
 *   - Adapt the standard-library include for the random-byte API.
 *
 * Original: pq-crystals/kyber (https://github.com/pq-crystals/kyber).
 * Upstream license: Public Domain (CC0) OR Apache-2.0.
 * See https://github.com/pq-crystals/kyber/blob/main/LICENSE
 */

#ifndef RANDOMBYTES_H
#define RANDOMBYTES_H

#include <stdio.h>
#include <stdint.h>

void randombytes(uint8_t *out, size_t outlen);

#endif
