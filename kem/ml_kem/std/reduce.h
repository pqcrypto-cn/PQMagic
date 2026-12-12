/*
 * Modified by PQMagic Dev Team:
 *   - Adapt parameter selection and exported symbol namespaces for PQMagic.
 *
 * Original: pq-crystals/kyber (https://github.com/pq-crystals/kyber),
 * ref/reduce.h.
 * Upstream license: Public Domain (CC0) OR Apache-2.0.
 * See https://github.com/pq-crystals/kyber/blob/main/LICENSE
 */

#ifndef REDUCE_H
#define REDUCE_H

#include <stdint.h>
#include "params.h"

#define MONT 2285 // 2^16 mod q
#define QINV 62209 // q^-1 mod 2^16

#define montgomery_reduce ML_KEM_NAMESPACE(_montgomery_reduce)
int16_t montgomery_reduce(int32_t a);

#define barrett_reduce ML_KEM_NAMESPACE(_barrett_reduce)
int16_t barrett_reduce(int16_t a);

#define csubq ML_KEM_NAMESPACE(_csubq)
int16_t csubq(int16_t x);

#endif
