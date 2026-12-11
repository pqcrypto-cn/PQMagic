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

/* Shared, allocation-free SM3 support for the ICCS evaluation helpers.
 * The helpers remain evaluation primitives, not replacements for SHAKE.
 */
#ifndef PQMAGIC_ICCS_SM3_INTERNAL_H
#define PQMAGIC_ICCS_SM3_INTERNAL_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef struct {
    uint32_t state[8];
    uint64_t total_bits;
    size_t used_bits;
    uint8_t block[64];
} iccs_sm3_ctx;

static uint32_t iccs_rotl32(uint32_t x, unsigned int n)
{
    n &= 31;
    return (x << n) | (x >> ((32 - n) & 31));
}

static void iccs_store32(uint8_t *out, uint32_t value)
{
    out[0] = (uint8_t)(value >> 24);
    out[1] = (uint8_t)(value >> 16);
    out[2] = (uint8_t)(value >> 8);
    out[3] = (uint8_t)value;
}

static void iccs_sm3_compress(uint32_t state[8], const uint8_t block[64])
{
    uint32_t w[68];
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
    for (size_t i = 0; i < 16; ++i) {
        w[i] = (uint32_t)block[4*i] << 24 | (uint32_t)block[4*i+1] << 16 |
               (uint32_t)block[4*i+2] << 8 | block[4*i+3];
    }
    for (size_t i = 16; i < 68; ++i) {
        uint32_t x = w[i-16] ^ w[i-9] ^ iccs_rotl32(w[i-3], 15);
        w[i] = x ^ iccs_rotl32(x, 15) ^ iccs_rotl32(x, 23) ^
               iccs_rotl32(w[i-13], 7) ^ w[i-6];
    }
    for (unsigned int i = 0; i < 64; ++i) {
        uint32_t ss1 = iccs_rotl32(iccs_rotl32(a, 12) + e +
                       iccs_rotl32(i < 16 ? UINT32_C(0x79cc4519) : UINT32_C(0x7a879d8a), i), 7);
        uint32_t ss2 = ss1 ^ iccs_rotl32(a, 12);
        uint32_t ff = i < 16 ? a ^ b ^ c : (a & b) | (a & c) | (b & c);
        uint32_t gg = i < 16 ? e ^ f ^ g : (e & f) | (~e & g);
        uint32_t tt1 = ff + d + ss2 + (w[i] ^ w[i+4]);
        uint32_t tt2 = gg + h + ss1 + w[i];
        d = c; c = iccs_rotl32(b, 9); b = a; a = tt1;
        h = g; g = iccs_rotl32(f, 19); f = e;
        e = tt2 ^ iccs_rotl32(tt2, 9) ^ iccs_rotl32(tt2, 17);
    }
    state[0] ^= a; state[1] ^= b; state[2] ^= c; state[3] ^= d;
    state[4] ^= e; state[5] ^= f; state[6] ^= g; state[7] ^= h;
}

static void iccs_sm3_init(iccs_sm3_ctx *ctx)
{
    static const uint32_t iv[8] = {
        0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600,
        0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e
    };
    memset(ctx, 0, sizeof(*ctx));
    memcpy(ctx->state, iv, sizeof(iv));
}

static int iccs_sm3_update_bits(iccs_sm3_ctx *ctx, const uint8_t *input, uint64_t bits)
{
    uint64_t consumed = 0;
    if ((bits && !input) || bits > UINT64_MAX - ctx->total_bits ||
        bits / 8 > SIZE_MAX - (bits % 8 != 0)) {
        return -1;
    }
    ctx->total_bits += bits;
    while (consumed < bits) {
        if (ctx->used_bits == 0 && consumed % 8 == 0 && bits - consumed >= 512) {
            iccs_sm3_compress(ctx->state, input + consumed / 8);
            consumed += 512;
        } else if (ctx->used_bits % 8 == 0 && consumed % 8 == 0 && bits - consumed >= 8) {
            size_t bytes = 64 - ctx->used_bits / 8;
            if ((bits - consumed) / 8 < bytes) bytes = (size_t)((bits - consumed) / 8);
            memcpy(ctx->block + ctx->used_bits / 8, input + consumed / 8, bytes);
            ctx->used_bits += bytes * 8;
            consumed += bytes * 8;
        } else {
            unsigned int bit = (input[consumed / 8] >> (7 - consumed % 8)) & 1;
            size_t byte = ctx->used_bits / 8;
            unsigned int shift = 7 - ctx->used_bits % 8;
            ctx->block[byte] = (uint8_t)((ctx->block[byte] & ~(1U << shift)) | (bit << shift));
            ++ctx->used_bits;
            ++consumed;
        }
        if (ctx->used_bits == 512) {
            iccs_sm3_compress(ctx->state, ctx->block);
            ctx->used_bits = 0;
        }
    }
    return 0;
}

/* Finalize a copy so callers can append a different counter to the same input. */
static void iccs_sm3_final(const iccs_sm3_ctx *input, uint8_t out[32])
{
    iccs_sm3_ctx ctx = *input;
    size_t byte = ctx.used_bits / 8;
    unsigned int remainder = ctx.used_bits % 8;
    ctx.block[byte] &= (uint8_t)(0xffU << (8 - remainder));
    ctx.block[byte] |= (uint8_t)(0x80U >> remainder);
    memset(ctx.block + byte + 1, 0, 63 - byte);
    if (ctx.used_bits >= 448) {
        iccs_sm3_compress(ctx.state, ctx.block);
        memset(ctx.block, 0, sizeof(ctx.block));
    }
    iccs_store32(ctx.block + 56, (uint32_t)(ctx.total_bits >> 32));
    iccs_store32(ctx.block + 60, (uint32_t)ctx.total_bits);
    iccs_sm3_compress(ctx.state, ctx.block);
    for (size_t i = 0; i < 8; ++i) iccs_store32(out + 4*i, ctx.state[i]);
}

#endif
