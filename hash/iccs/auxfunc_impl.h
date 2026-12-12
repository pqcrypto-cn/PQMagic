/*
 * Modified by PQMagic Dev Team, 2026:
 *   - Implement the submitted SM3/HMAC helper API without heap allocation.
 *
 * Origin: ICCS evaluation helper interfaces distributed with the NGCC
 * algorithm submissions; shared implementations introduced by PQMagic
 * in commit 6c7f559. These files are not copied from Kyber.
 * No explicit upstream license for the submitted helper interfaces was
 * identified in the imported material; this notice does not relicense it.
 */

/* Hardened implementation of the ICCS evaluation API. Valid short-input
 * outputs preserve the submitted SM3/HMAC construction. No heap is used.
 */
#include "sm3_internal.h"

static const uint8_t iccs_hmac_key[64] = {
    0x53,0x07,0xf6,0xd5,0xeb,0x6a,0x3c,0xed,0x3d,0x24,0xc5,0x3c,0xc9,0xc8,0x2c,0xce,
    0x2f,0x89,0x36,0x39,0x70,0x23,0xf0,0x69,0x5c,0x26,0xc8,0x0c,0x1a,0xb1,0x82,0xa7,
    0x1d,0xb0,0x2b,0xa9,0x2f,0x54,0x40,0x18,0x11,0x5a,0x96,0xe7,0x19,0x66,0x2c,0xa3,
    0x2b,0x7c,0x7e,0xfc,0x0a,0x6d,0x24,0x82,0x15,0x07,0x66,0xba,0x6f,0x65,0x5b,0x8e
};

static void iccs_hmac_init(iccs_sm3_ctx *ctx)
{
    uint8_t ipad[64];
    for (size_t i = 0; i < sizeof(ipad); ++i) ipad[i] = iccs_hmac_key[i] ^ 0x36;
    iccs_sm3_init(ctx);
    iccs_sm3_update_bits(ctx, ipad, 512);
}

static void iccs_hmac_final(const iccs_sm3_ctx *inner, uint8_t out[32])
{
    uint8_t digest[32], opad[64];
    iccs_sm3_ctx outer;
    iccs_sm3_final(inner, digest);
    for (size_t i = 0; i < sizeof(opad); ++i) opad[i] = iccs_hmac_key[i] ^ 0x5c;
    iccs_sm3_init(&outer);
    iccs_sm3_update_bits(&outer, opad, 512);
    iccs_sm3_update_bits(&outer, digest, 256);
    iccs_sm3_final(&outer, out);
}

int sm3hash(int digest_len_bits, const unsigned char *msg,
            unsigned long long msg_len_bits, unsigned char *digest)
{
    iccs_sm3_ctx ctx;
    if (digest_len_bits != 256 || !digest) return -4;
    iccs_sm3_init(&ctx);
    if (iccs_sm3_update_bits(&ctx, msg, msg_len_bits)) return -1;
    iccs_sm3_final(&ctx, digest);
    return 0;
}

int pseudohash(int digest_len_bits, const unsigned char *msg,
               unsigned long long msg_len_bits, unsigned char *digest)
{
    iccs_sm3_ctx ctx;
    uint8_t h[4][32], k[4][32];
    uint8_t tag[2];
    if ((digest_len_bits != 512 && digest_len_bits != 768 && digest_len_bits != 1024) || !digest)
        return -4;
    if ((!msg && msg_len_bits) || msg_len_bits > UINT64_MAX - 528 ||
        msg_len_bits / 8 > SIZE_MAX - (msg_len_bits % 8 != 0)) return -1;
    tag[0] = (uint8_t)(digest_len_bits / 256);
    tag[1] = 0;

    iccs_hmac_init(&ctx);
    iccs_sm3_update_bits(&ctx, tag, 16);
    iccs_sm3_update_bits(&ctx, msg, msg_len_bits);
    iccs_hmac_final(&ctx, k[0]);

    iccs_sm3_init(&ctx);
    iccs_sm3_update_bits(&ctx, msg, msg_len_bits);
    iccs_sm3_update_bits(&ctx, tag, 16);
    iccs_sm3_final(&ctx, h[0]);

    iccs_sm3_init(&ctx);
    iccs_sm3_update_bits(&ctx, k[0], 256);
    iccs_sm3_update_bits(&ctx, h[0], 256);
    iccs_sm3_final(&ctx, h[1]);
    if (digest_len_bits >= 768) {
        iccs_hmac_init(&ctx);
        iccs_sm3_update_bits(&ctx, h[0], 256);
        iccs_hmac_final(&ctx, k[1]);
        iccs_sm3_init(&ctx);
        iccs_sm3_update_bits(&ctx, h[1], 256);
        iccs_sm3_update_bits(&ctx, k[1], 256);
        iccs_sm3_final(&ctx, h[2]);
    }
    if (digest_len_bits == 1024) {
        iccs_hmac_init(&ctx);
        iccs_sm3_update_bits(&ctx, h[1], 256);
        iccs_hmac_final(&ctx, k[2]);
        iccs_hmac_init(&ctx);
        iccs_sm3_update_bits(&ctx, h[2], 256);
        iccs_hmac_final(&ctx, k[3]);
        iccs_sm3_init(&ctx);
        iccs_sm3_update_bits(&ctx, k[2], 256);
        iccs_sm3_update_bits(&ctx, h[2], 256);
        iccs_sm3_update_bits(&ctx, k[3], 256);
        iccs_sm3_final(&ctx, h[3]);
    }
    memcpy(digest, h, (size_t)digest_len_bits / 8);
    return 0;
}

int pseudoXOF(unsigned long long output_len_bits, const unsigned char *msg,
              unsigned long long msg_len_bits, unsigned char *output)
{
    iccs_sm3_ctx base;
    uint64_t remaining = output_len_bits;
    uint32_t counter = 1;
    if ((!output && output_len_bits) || msg_len_bits > UINT64_MAX - 32 ||
        output_len_bits > UINT64_C(0xffffffff) * 256 ||
        output_len_bits / 8 > SIZE_MAX - (output_len_bits % 8 != 0)) return -1;
    iccs_sm3_init(&base);
    if (iccs_sm3_update_bits(&base, msg, msg_len_bits)) return -1;
    /* Absorb all input before writing output: existing KDF callers use in-place buffers. */
    while (remaining) {
        iccs_sm3_ctx ctx = base;
        uint8_t count_bytes[4], block[32];
        size_t bits = remaining < 256 ? (size_t)remaining : 256;
        iccs_store32(count_bytes, counter);
        iccs_sm3_update_bits(&ctx, count_bytes, 32);
        iccs_sm3_final(&ctx, block);
        memcpy(output, block, (bits + 7) / 8);
        if (bits % 8) output[bits / 8] &= (uint8_t)(0xffU << (8 - bits % 8));
        output += (bits + 7) / 8;
        remaining -= bits;
        ++counter;
    }
    return 0;
}
