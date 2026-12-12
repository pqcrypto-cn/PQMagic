/*
 * Modified by PQMagic Dev Team, 2026:
 *   - Implement the submitted SM3 DRNG with stack-only derivation and input checks.
 *
 * Origin: ICCS evaluation helper interfaces distributed with the NGCC
 * algorithm submissions; shared implementations introduced by PQMagic
 * in commit 6c7f559. These files are not copied from Kyber.
 * No explicit upstream license for the submitted helper interfaces was
 * identified in the imported material; this notice does not relicense it.
 */

/* ICCS SM3 DRNG, with stack-only derivation and defined word rotations. */
#include "sm3_internal.h"

static void iccs_increment(uint8_t *value, size_t size)
{
    unsigned int carry = 1;
    while (size) {
        --size;
        unsigned int sum = value[size] + carry;
        value[size] = (uint8_t)sum;
        carry = sum >> 8;
    }
}

static void iccs_drng_df(uint8_t out[SEEDLEN], const uint8_t *input, size_t bytes)
{
    uint8_t material[((SEEDLEN + 31) / 32) * 32];
    uint8_t prefix[5];
    iccs_store32(prefix + 1, SEEDLEN * 8);
    for (size_t i = 0; i < sizeof(material) / 32; ++i) {
        iccs_sm3_ctx ctx;
        prefix[0] = (uint8_t)(i + 1);
        iccs_sm3_init(&ctx);
        iccs_sm3_update_bits(&ctx, prefix, 40);
        iccs_sm3_update_bits(&ctx, input, (uint64_t)bytes * 8);
        iccs_sm3_final(&ctx, material + 32*i);
    }
    memcpy(out, material, SEEDLEN);
}

int init_random_number(DRNG_ctx *drng, const unsigned char *seed,
                       unsigned long long seed_len_bytes)
{
    DRNG_ctx next = {{0}, {0}, {0}};
    uint8_t padded[1 + SEEDLEN];
    if (!drng || (!seed && seed_len_bytes) || seed_len_bytes > SIZE_MAX ||
        seed_len_bytes > (UINT64_MAX - 40) / 8) return -1;
    iccs_drng_df(next.V, seed, (size_t)seed_len_bytes);
    padded[0] = 0;
    memcpy(padded + 1, next.V, SEEDLEN);
    iccs_drng_df(next.C, padded, sizeof(padded));
    next.reseed_counter[SEEDLEN - 1] = 1;
    *drng = next;
    return 0;
}

int get_random_number(DRNG_ctx *drng, unsigned char *output,
                      unsigned long long output_bits)
{
    uint8_t data[SEEDLEN], digest[32], padded[1 + SEEDLEN];
    uint8_t h[SEEDLEN] = {0};
    uint64_t remaining = output_bits;
    unsigned int carry = 0, initialized = 0;
    if (!drng || (!output && output_bits) ||
        output_bits / 8 > SIZE_MAX - (output_bits % 8 != 0)) return -1;
    for (size_t i = 0; i < SEEDLEN; ++i) initialized |= drng->reseed_counter[i];
    if (!initialized) return -1;
    memcpy(data, drng->V, SEEDLEN);
    while (remaining) {
        iccs_sm3_ctx ctx;
        size_t bits = remaining < 256 ? (size_t)remaining : 256;
        iccs_sm3_init(&ctx);
        iccs_sm3_update_bits(&ctx, data, SEEDLEN * 8);
        iccs_sm3_final(&ctx, digest);
        memcpy(output, digest, (bits + 7) / 8);
        if (bits % 8) output[bits / 8] &= (uint8_t)(0xffU << (8 - bits % 8));
        output += (bits + 7) / 8;
        remaining -= bits;
        iccs_increment(data, SEEDLEN);
    }
    padded[0] = 3;
    memcpy(padded + 1, drng->V, SEEDLEN);
    iccs_sm3_ctx ctx;
    iccs_sm3_init(&ctx);
    iccs_sm3_update_bits(&ctx, padded, sizeof(padded) * 8);
    iccs_sm3_final(&ctx, h + SEEDLEN - 32);
    for (size_t i = SEEDLEN; i-- > 0;) {
        unsigned int sum = drng->V[i] + h[i] + drng->C[i] + drng->reseed_counter[i] + carry;
        drng->V[i] = (uint8_t)sum;
        carry = sum >> 8;
    }
    iccs_increment(drng->reseed_counter, SEEDLEN);
    return 0;
}
