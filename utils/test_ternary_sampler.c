#include <stdio.h>
#include <string.h>
#include "ternary_sampler.h"

static int check(const uint8_t *bytes, int byte_count, int wanted)
{
    int16_t expected[2048], actual[2048];
    int count = 0;
    /* Independent, variable-time definition of the submitted mapping. */
    for (int i = 0; i < byte_count && count < wanted; ++i) {
        if (bytes[i] >= 243) continue;
        unsigned int value = bytes[i];
        for (int digit = 0; digit < 5 && count < wanted; ++digit) {
            expected[count++] = (int16_t)(1 - (int)(value % 3));
            value /= 3;
        }
    }
    int actual_count = pqmagic_sample_ternary(actual, bytes, wanted, byte_count);
    return actual_count == count && memcmp(actual, expected, (size_t)count * sizeof(*actual)) == 0;
}

int main(void)
{
    uint8_t bytes[1100];
    for (unsigned int shift = 0; shift < 256; ++shift) {
        for (unsigned int i = 0; i < sizeof(bytes); ++i) bytes[i] = (uint8_t)(i + shift);
        if (!check(bytes, sizeof(bytes), 2048) || !check(bytes, 256, 512) ||
            !check(bytes, 11, 53)) return 1;
    }
    memset(bytes, 255, sizeof(bytes));
    if (!check(bytes, sizeof(bytes), 2048)) return 1;
    bytes[1099] = 242;
    if (!check(bytes, sizeof(bytes), 2048)) return 1;
    if (!check(bytes, 0, 0)) return 1;
    puts("Ternary sampler preserves accepted-byte order, partial groups and exhaustion");
    return 0;
}
