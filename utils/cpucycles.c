/*
 * Modified by PQMagic Dev Team:
 *   - Export the cycle-counter overhead routine through PQMAGIC_EXPORT.
 *
 * Original: pq-crystals/kyber (https://github.com/pq-crystals/kyber).
 * Upstream license: Public Domain (CC0) OR Apache-2.0.
 * See https://github.com/pq-crystals/kyber/blob/main/LICENSE
 */

#include <stdint.h>
#include "cpucycles.h"
#include "pqmagic_config.h"

PQMAGIC_EXPORT uint64_t cpucycles_overhead(void) {
  uint64_t t0, t1, overhead = -1LL;
  unsigned int i;

  for(i=0;i<100000;i++) {
    t0 = cpucycles();
    __asm__ volatile("");
    t1 = cpucycles();
    if(t1 - t0 < overhead)
      overhead = t1 - t0;
  }

  return overhead;
}
