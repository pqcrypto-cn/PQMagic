/*
 * Modified by PQMagic Dev Team:
 *   - Adapt parameter selection and exported symbol namespaces for PQMagic.
 *
 * Original: pq-crystals/kyber (https://github.com/pq-crystals/kyber),
 * ref/verify.h.
 * Upstream license: Public Domain (CC0) OR Apache-2.0.
 * See https://github.com/pq-crystals/kyber/blob/main/LICENSE
 */

#ifndef VERIFY_H
#define VERIFY_H

#include <stddef.h>
#include <stdint.h>
#include "params.h"

#define verify ML_KEM_NAMESPACE(_verify)
int verify(const uint8_t *a, const uint8_t *b, size_t len);

#define cmov ML_KEM_NAMESPACE(_cmov)
void cmov(uint8_t *r, const uint8_t *x, size_t len, uint8_t b);

#endif
