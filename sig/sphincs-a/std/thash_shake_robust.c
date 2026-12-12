/*
 * Modified by PQMagic Dev Team:
 *   - Pass hash state and seeds through the shared spx_ctx interface.
 *   - Adapt temporary-buffer declarations for supported C compilers.
 *   - Adjust includes to the PQMagic shared hash, utility or configuration headers.
 *
 * Original: sphincs-alpha/sphincs-a (https://github.com/sphincs-alpha/sphincs-a),
 * ref/thash_shake256_robust.c.
 * SPHINCS-Alpha is developed by the PQMagic team.
 * Code reused from SPHINCS+ retains its original license terms
 * and attribution notices. See the SPHINCS+ license:
 * https://github.com/sphincs/sphincsplus/blob/master/LICENSE
 */

#include <stdint.h>
#include <string.h>

#include "thash.h"
#include "address.h"
#include "params.h"
#include "utils.h"

#include "hash/keccak/fips202.h"

/**
 * Takes an array of inblocks concatenated arrays of SPX_N bytes.
 */
void thash(unsigned char *out, const unsigned char *in, unsigned int inblocks,
           const spx_ctx *ctx, uint32_t addr[8])
{
    SPX_VLA(uint8_t, buf, SPX_N + SPX_ADDR_BYTES + inblocks*SPX_N);
    SPX_VLA(uint8_t, bitmask, inblocks * SPX_N);
    unsigned int i;

    memcpy(buf, ctx->pub_seed, SPX_N);
    memcpy(buf + SPX_N, addr, SPX_ADDR_BYTES);

    shake256(bitmask, inblocks * SPX_N, buf, SPX_N + SPX_ADDR_BYTES);

    for (i = 0; i < inblocks * SPX_N; i++) {
        buf[SPX_N + SPX_ADDR_BYTES + i] = in[i] ^ bitmask[i];
    }

    shake256(out, SPX_N, buf, SPX_N + SPX_ADDR_BYTES + inblocks*SPX_N);
}
