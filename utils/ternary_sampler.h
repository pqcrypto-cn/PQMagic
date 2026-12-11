/*
* Copyright (c) 2017-2026 PQMagic Dev Team
*
* Licensed under the Apache License, Version 2.0 (the "License");
* you may not use this file except in compliance with the License.
* You may obtain a copy of the License at
*
* http://www.apache.org/licenses/LICENSE-2.0
*
* Unless required by applicable law or agreed to in writing, software
* distributed under the License is distributed on an "AS IS" BASIS,
* WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
* See the License for the specific language governing permissions and
* limitations under the License.
*/

#ifndef PQMAGIC_TERNARY_SAMPLER_H
#define PQMAGIC_TERNARY_SAMPLER_H

#include <stdint.h>

/* Compact accepted bytes without revealing their positions through branches or
 * addresses. The index in each sort key preserves the original KAT ordering.
 * Lengths are public and supplied by the NEV samplers, not by a byte API. */
static int pqmagic_sample_ternary(int16_t *out, const uint8_t *bytes,
                                int coefficients, int byte_count)
{
    unsigned int sort_size = 1;
    while (sort_size < (unsigned int)byte_count) sort_size *= 2;
    uint32_t entries[sort_size];
    uint32_t accepted = 0;

    for (unsigned int i = 0; i < sort_size; ++i) {
        entries[i] = UINT32_MAX;
        if (i < (unsigned int)byte_count) {
            uint32_t rejected = (242u - bytes[i]) >> 31;
            entries[i] = (rejected << 31) | (i << 8) | bytes[i];
            accepted += 1u - rejected;
        }
    }

    /* Bitonic network: compare directions and memory accesses are public. */
    for (unsigned int width = 2; width <= sort_size; width *= 2) {
        for (unsigned int stride = width / 2; stride; stride /= 2) {
            for (unsigned int i = 0; i < sort_size; ++i) {
                unsigned int partner = i ^ stride;
                if (partner > i) {
                    uint32_t a = entries[i], b = entries[partner];
                    uint32_t swap = (uint32_t)(((uint64_t)b - a) >> 63);
                    if (i & width) swap = (uint32_t)(((uint64_t)a - b) >> 63);
                    /* Keep the compiler from turning the mask into a branch. */
                    volatile uint32_t mask = 0u - swap;
                    uint32_t difference = (a ^ b) & mask;
                    entries[i] = a ^ difference;
                    entries[partner] = b ^ difference;
                }
            }
        }
    }

    for (int i = 0; i < coefficients; i += 5) {
        uint32_t value = (unsigned int)(i / 5) < sort_size ? entries[i / 5] & 255u : 0;
        for (int digit = 0; digit < 5 && i + digit < coefficients; ++digit) {
            uint32_t quotient = (value * 0xAAABu) >> 17;
            out[i + digit] = (int16_t)(1 - (int)(value - 3 * quotient));
            value = quotient;
        }
    }

    uint32_t available = 5 * accepted;
    uint32_t excess = ((uint32_t)coefficients - available) >> 31;
    return (int)(available - ((available - (uint32_t)coefficients) & (0u - excess)));
}

#endif
