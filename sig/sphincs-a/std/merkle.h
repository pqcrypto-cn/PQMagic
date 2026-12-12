/*
 * Modified by PQMagic Dev Team:
 *   - Adapt parameter selection and exported symbol namespaces for PQMagic.
 *   - Pass hash state and seeds through the shared spx_ctx interface.
 *   - Adjust includes to the PQMagic shared hash, utility or configuration headers.
 *
 * Original: sphincs-alpha/sphincs-a (https://github.com/sphincs-alpha/sphincs-a),
 * ref/merkle.h.
 * SPHINCS-Alpha is developed by the PQMagic team.
 * Code reused from SPHINCS+ retains its original license terms
 * and attribution notices. See the SPHINCS+ license:
 * https://github.com/sphincs/sphincsplus/blob/master/LICENSE
 */

#if !defined( MERKLE_H_ )
#define MERKLE_H_

#include <stdint.h>
#include "config.h"
#include "context.h"

/* Generate a Merkle signature (WOTS signature followed by the Merkle */
/* authentication path) */
#define merkle_sign SPX_NAMESPACE(merkle_sign)
void merkle_sign(uint8_t *sig, unsigned char *root,
        const spx_ctx* ctx,
        uint32_t wots_addr[8], uint32_t tree_addr[8],
        uint32_t idx_leaf);

/* Compute the root node of the top-most subtree. */
#define merkle_gen_root SPX_NAMESPACE(merkle_gen_root)
void merkle_gen_root(unsigned char *root, const spx_ctx* ctx);

#endif /* MERKLE_H_ */
