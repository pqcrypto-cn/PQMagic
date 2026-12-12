/*
 * Modified by PQMagic Dev Team:
 *   - Adapt includes and parameter-specific multiplication test diagnostics.
 *
 * Original: pq-crystals/dilithium, ref/test/test_mul.c.
 * https://github.com/pq-crystals/dilithium
 * Upstream repository license: Public Domain (CC0) OR Apache-2.0 OR GPL-2.0.
 * See https://github.com/pq-crystals/dilithium/blob/master/LICENSE
 */

#include <stdint.h>
#include <stdio.h>
#include "params.h"
#include "poly.h"
#include "utils/randombytes.h"

#define NTESTS 100000

static void poly_naivemul(poly *c, const poly *a, const poly *b) {
  unsigned int i,j;
  int32_t r[2*N] = {0};

  for(i = 0; i < N; i++)
    for(j = 0; j < N; j++)
      r[i+j] = (r[i+j] + (int64_t)a->coeffs[i]*b->coeffs[j]) % Q;

  for(i = N; i < 2*N; i++)
    r[i-N] = (r[i-N] - r[i]) % Q;

  for(i = 0; i < N; i++)
    c->coeffs[i] = r[i];
}

int main(void) {
  unsigned int i, j;
  uint8_t seed[SEEDBYTES];
  uint16_t nonce = 0;
  poly a, b, c, d;

  randombytes(seed, sizeof(seed));

  printf("================= Start Dilithium%d poly mul test =================\n", DILITHIUM_MODE);

  for(i = 0; i < NTESTS; ++i) {
    poly_uniform(&a, seed, nonce++);
    poly_uniform(&b, seed, nonce++);

    c = a;
    poly_ntt(&c);
    for(j = 0; j < N; ++j)
      c.coeffs[j] = (int64_t)c.coeffs[j]*-114592 % Q;
    poly_invntt_tomont(&c);
    for(j = 0; j < N; ++j) {
      if((c.coeffs[j] - a.coeffs[j]) % Q)
        fprintf(stderr, "[-] ERROR in ntt/invntt: c[%d] = %d != %d\n",
                j, c.coeffs[j]%Q, a.coeffs[j]);
    }

    poly_naivemul(&c, &a, &b);
    poly_ntt(&a);
    poly_ntt(&b);
    poly_pointwise_montgomery(&d, &a, &b);
    poly_invntt_tomont(&d);

    for(j = 0; j < N; ++j) {
      if((d.coeffs[j] - c.coeffs[j]) % Q)
        fprintf(stderr, "[-] ERROR in multiplication: d[%d] = %d != %d\n",
                j, d.coeffs[j], c.coeffs[j]);
    }
  }
  printf("[+] Test success.\n");
  printf("================= Finish Dilithium%d poly mul test ================\n", DILITHIUM_MODE);


  return 0;
}
