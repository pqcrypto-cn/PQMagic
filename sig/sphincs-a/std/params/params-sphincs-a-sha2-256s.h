/*
 * Modified by PQMagic Dev Team:
 *   - Adjust includes to the PQMagic shared hash, utility or configuration headers.
 *   - Adapt the SPHINCS-Alpha parameter definitions and hash-backend selectors.
 *
 * Original: sphincs-alpha/sphincs-a (https://github.com/sphincs-alpha/sphincs-a),
 * ref/params/sphincsalpha-sha256-256s.h.
 * SPHINCS-Alpha is developed by the PQMagic team.
 * Code reused from SPHINCS+ retains its original license terms
 * and attribution notices. See the SPHINCS+ license:
 * https://github.com/sphincs/sphincsplus/blob/master/LICENSE
 */

#ifndef SPX_PARAMS_H
#define SPX_PARAMS_H

/* Hash output length in bytes. */
#define SPX_N 32
/* Height of the hypertree. */
#define SPX_FULL_HEIGHT 66
/* Number of subtree layer. */
#define SPX_D 11
/* FORS tree dimensions. */
#define SPX_FORS_HEIGHT 13
#define SPX_FORS_TREES 23
/* Winternitz parameter, */
#define SPX_WOTS_W 79

/* The hash function is defined by linking a different hash.c file, as opposed
   to setting a #define constant. */

/* This is a SHA2-based parameter set, hence whether we use SHA-256
 * exclusively or we use both SHA-256 and SHA-512 is controlled by
 * the following #define */
#define SPX_SHA512 1  /* Use SHA-512 for H and T_l, l >= 2 */

/* For clarity */
#define SPX_ADDR_BYTES 32
 
#define SPX_WOTS_LEN 42
#define SPX_WOTS_BYTES (SPX_WOTS_LEN * SPX_N)
#define SPX_WOTS_PK_BYTES SPX_WOTS_BYTES

/* Subtree size. */
#define SPX_TREE_HEIGHT (SPX_FULL_HEIGHT / SPX_D)

#if SPX_TREE_HEIGHT * SPX_D != SPX_FULL_HEIGHT
    #error SPX_D should always divide SPX_FULL_HEIGHT
#endif

/* FORS parameters. */
#define SPX_FORS_MSG_BYTES ((SPX_FORS_HEIGHT * SPX_FORS_TREES + 7) / 8)
#define SPX_FORS_BYTES ((SPX_FORS_HEIGHT + 1) * SPX_FORS_TREES * SPX_N)
#define SPX_FORS_PK_BYTES SPX_N

/* Resulting SPX sizes. */
#define SPX_BYTES (SPX_N + SPX_FORS_BYTES + SPX_D * SPX_WOTS_BYTES +\
                   SPX_FULL_HEIGHT * SPX_N)
#define SPX_PK_BYTES (2 * SPX_N)
#define SPX_SK_BYTES (2 * SPX_N + SPX_PK_BYTES)

#include "../sha2_offsets.h"

#endif
