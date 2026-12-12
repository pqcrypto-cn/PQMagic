/*
 * Modified by PQMagic Dev Team:
 *   - Adjust includes to the PQMagic shared hash, utility or configuration headers.
 *
 * Original: sphincs/sphincsplus (https://github.com/sphincs/sphincsplus),
 * ref/thash_shake_simple.c.
 * Upstream repository license expression:
 * (LicenseRef-SPHINCS-PLUS-Public-Domain OR CC0-1.0 OR 0BSD OR MIT-0)
 * AND MIT; retain component-specific notices.
 * See https://github.com/sphincs/sphincsplus/blob/master/LICENSE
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

    memcpy(buf, ctx->pub_seed, SPX_N);
    memcpy(buf + SPX_N, addr, SPX_ADDR_BYTES);
    memcpy(buf + SPX_N + SPX_ADDR_BYTES, in, inblocks * SPX_N);

    shake256(out, SPX_N, buf, SPX_N + SPX_ADDR_BYTES + inblocks*SPX_N);
}
