/*
 *  SPDX-License-Identifier: MIT
 */
/*
 * Modifications Copyright (c) 2026 PQMagic Dev Team
 *   2026-11: Check random-number generation failures and message length
 *   bounds; initialize the reported signature length on failure.
 *   Modification record: 6c7f559.
 */


#include "SIG_AlgorithmInstance.h"
#include "drng.h"
#include "parameters.h"
#include "rsd.h"
#include "voleith_impl.h"
#include "instances.h"
#include "endian_compat.h"

#include <string.h>
#include <stdint.h>

extern DRNG_ctx drng_algorithm;

#ifdef PQMAGIC_USE_SYSTEM_RANDOM
#include "utils/randombytes.h"
#undef get_random_number
#define get_random_number(ctx, output, output_bits) \
  (randombytes((output), ((output_bits) + 7) / 8), 0)
#endif

#if 385 != (64 + 321)
#error "invalid public key size"
#endif

#if 128 != (64 + 512 / 8)
#error "invalid secret key size"
#endif

unsigned long long sig_get_pk_len_bytes(void) {
  return 385;
}

unsigned long long sig_get_sk_len_bytes(void) {
  return 128;
}

unsigned long long sig_get_sn_len_bytes(void) {
  return 72611;
}

int sig_keygen(
    unsigned char *pk, unsigned long long *pk_len_bytes,
    unsigned char *sk, unsigned long long *sk_len_bytes)
{
  if (!pk || !pk_len_bytes || !sk || !sk_len_bytes) {
    return -1;
  }

  const unsigned int csp          = 512;
  const unsigned int input_size   = 64;

  // memory layout of the secret key: public seed || secret seed
  unsigned char *seed_sk = sk + input_size;

  if (get_random_number(&drng_algorithm, seed_sk, csp) != 0) return -1;
  if (get_random_number(&drng_algorithm, sk, input_size * 8) != 0) return -1;

  const sig_paramset_t* params = sig_get_paramset(RESOLVED_ALPHA_512F);

  // memory layout of the public key: public seed || syndrome
  memcpy(pk, sk, input_size);
  rsd_owf(seed_sk, sk, pk + input_size, params);

  *pk_len_bytes = 385;
  *sk_len_bytes = 128;

  return 0;
}

int sig_sign(
    unsigned char *sk, unsigned long long sk_len_bytes,
    unsigned char *m, unsigned long long m_len_bytes,
    unsigned char *sn, unsigned long long *sn_len_bytes)
{
  if (sn_len_bytes) *sn_len_bytes = 0;
  if (!sk || !sn || !sn_len_bytes || (!m && m_len_bytes) ||
      m_len_bytes > SIZE_MAX || m_len_bytes > UINT64_MAX / 8 - 4096) {
    return -1;
  }

  if (sk_len_bytes != 128) {
    return -1;
  }

  const unsigned int input_size = 64;

  unsigned char rho[512 / 8];
  if (get_random_number(&drng_algorithm, rho, 512) != 0) return -1;

  // Unpack secret key: public seed || secret seed
  const unsigned char *owf_input = sk;
  const unsigned char *owf_key   = sk + input_size;

  // Compute OWF output and witness
  unsigned char owf_output[321];
  const sig_paramset_t* params = sig_get_paramset(RESOLVED_ALPHA_512F);
  rsd_owf(owf_key, owf_input, owf_output, params);

  unsigned char witness[(2816 + 7) / 8];
  rsd_extend_witness(witness, owf_key, owf_input, params);

  *sn_len_bytes = 72611;
  voleith_sign(sn, m, m_len_bytes, owf_key, owf_input, owf_output, witness,
               rho, sizeof(rho), params);

  memset(witness, 0, sizeof(witness));
  memset(owf_output, 0, sizeof(owf_output));

  return 0;
}

int sig_verify(
    unsigned char *pk, unsigned long long pk_len_bytes,
    unsigned char *sn, unsigned long long sn_len_bytes,
    unsigned char *m, unsigned long long m_len_bytes)
{
  if (!pk || !sn || (!m && m_len_bytes) ||
      m_len_bytes > SIZE_MAX || m_len_bytes > UINT64_MAX / 8 - 4096) {
    return -1;
  }

  if (pk_len_bytes != 385) {
    return -1;
  }

  if (sn_len_bytes != 72611) {
    return -1;
  }

  const sig_paramset_t* params = sig_get_paramset(RESOLVED_ALPHA_512F);
  return voleith_verify(m, m_len_bytes, sn, pk, pk + 64, params);
}
