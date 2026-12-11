/*
 *  SPDX-License-Identifier: MIT
 */
/*
 * Modifications Copyright (c) 2026 PQMagic Dev Team
 *   2026-11: Use the shared streaming SM3/counter XOF implementation
 *   instead of buffering transcripts and repeatedly allocating output.
 *   Modification record: 6c7f559.
 */


#ifndef XOF_H
#define XOF_H

/*
 * XOF (eXtendable Output Function) — dual-mode hash interface.
 *
 * Provides the same init / update / final / squeeze / clear API as hash_shake.h,
 * with two backends controlled by the -Dxof build option:
 *
 *   SHAKE (default):   Existing Keccak/SHAKE implementation from hash_shake.h.
 *                       csp selects SHAKE128 (128), SHAKE256 (160/192/256), or
 *                       raw Keccak[c*2,2c] (384/512).
 *
 *   pseudoXOF:         Streaming SM3 + counter, compatible with pseudoXOF().
 *                       No transcript/output heap buffers are needed.
 *                       csp is ignored (SM3 is fixed).
 *
 * Usage (identical in both modes):
 *   hash_context ctx;
 *   hash_init(&ctx, csp);
 *   hash_update(&ctx, data, datalen);
 *   hash_final(&ctx);
 *   hash_squeeze(&ctx, out, outlen);
 *   hash_clear(&ctx);
 */

#if defined(XOF_PSEUDO)

#include "../../../../hash/iccs/xof_impl.h"

#else /* XOF_SHAKE (default) — delegate to existing Keccak implementation */

#include "hash_shake.h"

#define hash_copy(dst, src) memcpy(dst, src, sizeof(*(dst)))

#endif /* XOF_SHAKE */

#endif /* XOF_H */
