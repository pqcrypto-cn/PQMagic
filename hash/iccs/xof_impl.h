/*
 * Modified by PQMagic Dev Team, 2026:
 *   - Implement incremental SM3/counter expansion, context copies and squeeze.
 *
 * Origin: ICCS evaluation helper interfaces distributed with the NGCC
 * algorithm submissions; shared implementations introduced by PQMagic
 * in commit 6c7f559. These files are not copied from Kyber.
 * No explicit upstream license for the submitted helper interfaces was
 * identified in the imported material; this notice does not relicense it.
 */

/* Streaming SM3-counter XOF for the ICCS evaluation backends.
 * Each output block is SM3(message || counter_be32), counter starting at one.
 * Context copies and incremental squeeze need no heap allocation.
 */
#ifndef PQMAGIC_ICCS_XOF_IMPL_H
#define PQMAGIC_ICCS_XOF_IMPL_H

#include "sm3_internal.h"
#include <stdlib.h>

typedef struct {
    iccs_sm3_ctx message;
    uint64_t squeezed;
    int finalized;
} hash_context;

static inline void hash_init(hash_context *ctx, unsigned int security_param)
{
    (void)security_param;
    iccs_sm3_init(&ctx->message);
    ctx->squeezed = 0;
    ctx->finalized = 0;
}

static inline void hash_update(hash_context *ctx, const uint8_t *data, size_t size)
{
    /* The byte API checks message lengths. Internal contract violations must
     * not silently turn an incomplete transcript into a valid signature. */
    if (ctx->finalized || size > (UINT64_MAX - 32 - ctx->message.total_bits) / 8 ||
        iccs_sm3_update_bits(&ctx->message, data, (uint64_t)size * 8)) abort();
}

static inline void hash_update_uint32_le(hash_context *ctx, uint32_t value)
{
    uint8_t bytes[4] = {(uint8_t)value, (uint8_t)(value >> 8),
                        (uint8_t)(value >> 16), (uint8_t)(value >> 24)};
    hash_update(ctx, bytes, sizeof(bytes));
}

static inline void hash_init_prefix(hash_context *ctx, unsigned int security_param, uint8_t prefix)
{
    hash_init(ctx, security_param);
    hash_update(ctx, &prefix, 1);
}

static inline void hash_final(hash_context *ctx)
{
    ctx->finalized = 1;
}

static inline void hash_squeeze(hash_context *ctx, uint8_t *out, size_t size)
{
    if (size > UINT64_C(0xffffffff) * 32 - ctx->squeezed || (!out && size)) abort();
    hash_final(ctx);
    while (size) {
        iccs_sm3_ctx block_ctx = ctx->message;
        uint8_t counter[4], block[32];
        size_t offset = (size_t)(ctx->squeezed % 32);
        size_t count = 32 - offset;
        if (count > size) count = size;
        iccs_store32(counter, (uint32_t)(ctx->squeezed / 32 + 1));
        iccs_sm3_update_bits(&block_ctx, counter, 32);
        iccs_sm3_final(&block_ctx, block);
        memcpy(out, block + offset, count);
        out += count;
        size -= count;
        ctx->squeezed += count;
    }
}

static inline void hash_copy(hash_context *dst, const hash_context *src) { *dst = *src; }
static inline void hash_clear(hash_context *ctx) { memset(ctx, 0, sizeof(*ctx)); }

typedef struct { hash_context instances[4]; } hash_context_x4;

static inline void hash_init_x4(hash_context_x4 *ctx, unsigned int sp)
{ for (unsigned int i = 0; i < 4; ++i) hash_init(&ctx->instances[i], sp); }

static inline void hash_update_x4(hash_context_x4 *ctx, const uint8_t **data, size_t size)
{ for (unsigned int i = 0; i < 4; ++i) hash_update(&ctx->instances[i], data[i], size); }

static inline void hash_update_x4_4(hash_context_x4 *ctx, const uint8_t *a, const uint8_t *b,
                                   const uint8_t *c, const uint8_t *d, size_t size)
{
    const uint8_t *data[4] = {a, b, c, d};
    hash_update_x4(ctx, data, size);
}

static inline void hash_update_x4_1(hash_context_x4 *ctx, const uint8_t *data, size_t size)
{ for (unsigned int i = 0; i < 4; ++i) hash_update(&ctx->instances[i], data, size); }

static inline void hash_init_prefix_x4(hash_context_x4 *ctx, unsigned int sp, uint8_t prefix)
{ for (unsigned int i = 0; i < 4; ++i) hash_init_prefix(&ctx->instances[i], sp, prefix); }

static inline void hash_final_x4(hash_context_x4 *ctx)
{ for (unsigned int i = 0; i < 4; ++i) hash_final(&ctx->instances[i]); }

static inline void hash_squeeze_x4(hash_context_x4 *ctx, uint8_t **out, size_t size)
{ for (unsigned int i = 0; i < 4; ++i) hash_squeeze(&ctx->instances[i], out[i], size); }

static inline void hash_squeeze_x4_4(hash_context_x4 *ctx, uint8_t *a, uint8_t *b,
                                    uint8_t *c, uint8_t *d, size_t size)
{
    uint8_t *out[4] = {a, b, c, d};
    hash_squeeze_x4(ctx, out, size);
}

static inline void hash_clear_x4(hash_context_x4 *ctx)
{ for (unsigned int i = 0; i < 4; ++i) hash_clear(&ctx->instances[i]); }

static inline void hash_update_x4_uint32_le(hash_context_x4 *ctx, uint32_t value)
{ for (unsigned int i = 0; i < 4; ++i) hash_update_uint32_le(&ctx->instances[i], value); }

static inline void hash_update_x4_uint32s_le(hash_context_x4 *ctx, const uint32_t values[4])
{ for (unsigned int i = 0; i < 4; ++i) hash_update_uint32_le(&ctx->instances[i], values[i]); }

#endif
