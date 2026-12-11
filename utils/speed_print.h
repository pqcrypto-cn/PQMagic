/*
 * Modified by PQMagic Dev Team:
 *   - Document the CSV_PRINT output selection.
 *
 * Original: pq-crystals/kyber (https://github.com/pq-crystals/kyber).
 * Upstream license: Public Domain (CC0) OR Apache-2.0.
 * See https://github.com/pq-crystals/kyber/blob/main/LICENSE
 */

#ifndef PRINT_SPEED_H
#define PRINT_SPEED_H

#include <stddef.h>
#include <stdint.h>

/* Activate when interested in CSV results
#define CSV_PRINT
*/

void print_results(const char *s, uint64_t *t, size_t tlen);

#endif
