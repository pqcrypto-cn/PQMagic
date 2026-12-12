/*
 * Modified by PQMagic Dev Team:
 *   - Adapt parameter selection and exported symbol namespaces for PQMagic.
 *   - Pass hash state and seeds through the shared spx_ctx interface.
 *   - Adjust includes to the PQMagic shared hash, utility or configuration headers.
 *
 * Original: sphincs-alpha/sphincs-a (https://github.com/sphincs-alpha/sphincs-a),
 * ref/thash.h.
 * SPHINCS-Alpha is developed by the PQMagic team.
 * Code reused from SPHINCS+ retains its original license terms
 * and attribution notices. See the SPHINCS+ license:
 * https://github.com/sphincs/sphincsplus/blob/master/LICENSE
 */

#ifndef SPX_THASH_H
#define SPX_THASH_H

#include "context.h"
#include "params.h"

#include <stdint.h>

#define thash SPX_NAMESPACE(thash)
void thash(unsigned char *out, const unsigned char *in, unsigned int inblocks,
           const spx_ctx *ctx, uint32_t addr[8]);

#endif
