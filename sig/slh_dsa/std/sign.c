/*
 * Modified by PQMagic Dev Team:
 *   - 2025-01: Export signature entry points through PQMAGIC_EXPORT for Windows.
 *   - 2026-11: Encode contexts in public signing/verification wrappers and
 *     expose explicit internal entry points for raw-message operations.
 *
 * Original: sphincs/sphincsplus (https://github.com/sphincs/sphincsplus).
 * Upstream repository license expression:
 * (LicenseRef-SPHINCS-PLUS-Public-Domain OR CC0-1.0 OR 0BSD OR MIT-0)
 * AND MIT. Component-specific notices remain applicable.
 * License reference:
 * https://github.com/sphincs/sphincsplus/blob/7ec789ace6874d875f4bb84cb61b81155398167e/LICENSE
 */

#include <stddef.h>
#include <string.h>
#include <stdint.h>
#include <limits.h>
#include "utils/sign_context.h"

#include "api.h"
#include "params.h"
#include "wots.h"
#include "fors.h"
#include "hash.h"
#include "thash.h"
#include "address.h"
#include "randombytes.h"
#include "utils.h"
#include "merkle.h"
#include "pqmagic_config.h"

/*
 * Returns the length of a secret key, in bytes
 */
unsigned long long crypto_sign_secretkeybytes(void)
{
    return CRYPTO_SECRETKEYBYTES;
}

/*
 * Returns the length of a public key, in bytes
 */
unsigned long long crypto_sign_publickeybytes(void)
{
    return CRYPTO_PUBLICKEYBYTES;
}

/*
 * Returns the length of a signature, in bytes
 */
unsigned long long crypto_sign_bytes(void)
{
    return CRYPTO_BYTES;
}

/*
 * Returns the length of the seed required to generate a key pair, in bytes
 */
unsigned long long crypto_sign_seedbytes(void)
{
    return CRYPTO_SEEDBYTES;
}

/*
 * Generates an SPX key pair given a seed of length
 * Format sk: [SK_SEED || SK_PRF || PUB_SEED || root]
 * Format pk: [PUB_SEED || root]
 */
PQMAGIC_EXPORT int crypto_sign_seed_keypair(unsigned char *pk, unsigned char *sk,
                             const unsigned char *seed)
{
    spx_ctx ctx;

    /* Initialize SK_SEED, SK_PRF and PUB_SEED from seed. */
    memcpy(sk, seed, CRYPTO_SEEDBYTES);

    memcpy(pk, sk + 2*SPX_N, SPX_N);

    memcpy(ctx.pub_seed, pk, SPX_N);
    memcpy(ctx.sk_seed, sk, SPX_N);

    /* This hook allows the hash function instantiation to do whatever
       preparation or computation it needs, based on the public seed. */
    initialize_hash_function(&ctx);

    /* Compute root node of the top-most subtree. */
    merkle_gen_root(sk + 3*SPX_N, &ctx);

    memcpy(pk + SPX_N, sk + 3*SPX_N, SPX_N);

    return 0;
}

/*
 * Generates an SPX key pair.
 * Format sk: [SK_SEED || SK_PRF || PUB_SEED || root]
 * Format pk: [PUB_SEED || root]
 */
PQMAGIC_EXPORT int crypto_sign_keypair(unsigned char *pk, unsigned char *sk)
{
  unsigned char seed[CRYPTO_SEEDBYTES];
  randombytes(seed, CRYPTO_SEEDBYTES);
  crypto_sign_seed_keypair(pk, sk, seed);

  return 0;
}

/**
 * Returns an array containing a detached signature.
 */
PQMAGIC_EXPORT int crypto_sign_signature_internal(uint8_t *sig, size_t *siglen,
                          const uint8_t *m, size_t mlen, const uint8_t *sk,
                          const uint8_t *optrand)
{
    spx_ctx ctx;
    static const uint8_t empty = 0;
    if (siglen == NULL) return -1;
    *siglen = 0;
    if (sig == NULL || sk == NULL || (mlen != 0 && m == NULL)) return -1;
    if (m == NULL) m = &empty;
    if (optrand == NULL) optrand = sk + 2 * SPX_N;

    const unsigned char *sk_prf = sk + SPX_N;
    const unsigned char *pk = sk + 2*SPX_N;

    unsigned char mhash[SPX_FORS_MSG_BYTES];
    unsigned char root[SPX_N];
    uint32_t i;
    uint64_t tree;
    uint32_t idx_leaf;
    uint32_t wots_addr[8] = {0};
    uint32_t tree_addr[8] = {0};

    memcpy(ctx.sk_seed, sk, SPX_N);
    memcpy(ctx.pub_seed, pk, SPX_N);

    /* This hook allows the hash function instantiation to do whatever
       preparation or computation it needs, based on the public seed. */
    initialize_hash_function(&ctx);

    set_type(wots_addr, SPX_ADDR_TYPE_WOTS);
    set_type(tree_addr, SPX_ADDR_TYPE_HASHTREE);

    /* Compute the digest randomization value. */
    gen_message_random(sig, sk_prf, optrand, m, mlen, &ctx);

    /* Derive the message digest and leaf index from R, PK and M. */
    hash_message(mhash, &tree, &idx_leaf, sig, pk, m, mlen, &ctx);
    sig += SPX_N;

    set_tree_addr(wots_addr, tree);
    set_keypair_addr(wots_addr, idx_leaf);

    /* Sign the message hash using FORS. */
    fors_sign(sig, root, mhash, &ctx, wots_addr);
    sig += SPX_FORS_BYTES;

    for (i = 0; i < SPX_D; i++) {
        set_layer_addr(tree_addr, i);
        set_tree_addr(tree_addr, tree);

        copy_subtree_addr(wots_addr, tree_addr);
        set_keypair_addr(wots_addr, idx_leaf);

        merkle_sign(sig, root, &ctx, wots_addr, tree_addr, idx_leaf);
        sig += SPX_WOTS_BYTES + SPX_TREE_HEIGHT * SPX_N;

        /* Update the indices for the next layer. */
        idx_leaf = (tree & ((1 << SPX_TREE_HEIGHT)-1));
        tree = tree >> SPX_TREE_HEIGHT;
    }

    *siglen = SPX_BYTES;

    return 0;
}

/**
 * Verifies a detached signature and message under a given public key.
 */
PQMAGIC_EXPORT int crypto_sign_verify_internal(const uint8_t *sig, size_t siglen,
                       const uint8_t *m, size_t mlen, const uint8_t *pk)
{
    spx_ctx ctx;
    static const uint8_t empty = 0;
    if (sig == NULL || pk == NULL || (mlen != 0 && m == NULL)) return -1;
    if (m == NULL) m = &empty;
    const unsigned char *pub_root = pk + SPX_N;
    unsigned char mhash[SPX_FORS_MSG_BYTES];
    unsigned char wots_pk[SPX_WOTS_BYTES];
    unsigned char root[SPX_N];
    unsigned char leaf[SPX_N];
    unsigned int i;
    uint64_t tree;
    uint32_t idx_leaf;
    uint32_t wots_addr[8] = {0};
    uint32_t tree_addr[8] = {0};
    uint32_t wots_pk_addr[8] = {0};

    if (siglen != SPX_BYTES) {
        return -1;
    }

    memcpy(ctx.pub_seed, pk, SPX_N);

    /* This hook allows the hash function instantiation to do whatever
       preparation or computation it needs, based on the public seed. */
    initialize_hash_function(&ctx);

    set_type(wots_addr, SPX_ADDR_TYPE_WOTS);
    set_type(tree_addr, SPX_ADDR_TYPE_HASHTREE);
    set_type(wots_pk_addr, SPX_ADDR_TYPE_WOTSPK);

    /* Derive the message digest and leaf index from R || PK || M. */
    /* The additional SPX_N is a result of the hash domain separator. */
    hash_message(mhash, &tree, &idx_leaf, sig, pk, m, mlen, &ctx);
    sig += SPX_N;

    /* Layer correctly defaults to 0, so no need to set_layer_addr */
    set_tree_addr(wots_addr, tree);
    set_keypair_addr(wots_addr, idx_leaf);

    fors_pk_from_sig(root, sig, mhash, &ctx, wots_addr);
    sig += SPX_FORS_BYTES;

    /* For each subtree.. */
    for (i = 0; i < SPX_D; i++) {
        set_layer_addr(tree_addr, i);
        set_tree_addr(tree_addr, tree);

        copy_subtree_addr(wots_addr, tree_addr);
        set_keypair_addr(wots_addr, idx_leaf);

        copy_keypair_addr(wots_pk_addr, wots_addr);

        /* The WOTS public key is only correct if the signature was correct. */
        /* Initially, root is the FORS pk, but on subsequent iterations it is
           the root of the subtree below the currently processed subtree. */
        wots_pk_from_sig(wots_pk, sig, root, &ctx, wots_addr);
        sig += SPX_WOTS_BYTES;

        /* Compute the leaf node using the WOTS public key. */
        thash(leaf, wots_pk, SPX_WOTS_LEN, &ctx, wots_pk_addr);

        /* Compute the root node of this subtree. */
        compute_root(root, leaf, idx_leaf, 0, sig, SPX_TREE_HEIGHT,
                     &ctx, tree_addr);
        sig += SPX_TREE_HEIGHT * SPX_N;

        /* Update the indices for the next layer. */
        idx_leaf = (tree & ((1 << SPX_TREE_HEIGHT)-1));
        tree = tree >> SPX_TREE_HEIGHT;
    }

    /* Check if the root node equals the root node in the public key. */
    if (memcmp(root, pub_root, SPX_N)) {
        return -1;
    }

    return 0;
}



/* Pure message encoding is shared by SLH-DSA and the PQMagic Alpha wrapper. */
PQMAGIC_EXPORT int crypto_sign_signature_ctx(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context,
        size_t context_len, const uint8_t *sk)
{
    uint8_t *encoded;
    size_t encoded_len;
    uint8_t optrand[SPX_N];
    int status;
    if (siglen == NULL) return -1;
    *siglen = 0;
    if (sig == NULL || sk == NULL ||
        pqmagic_encode_sign_context(&encoded, &encoded_len, m, mlen,
                                    context, context_len) != 0) return -1;
    randombytes(optrand, sizeof(optrand));
    status = crypto_sign_signature_internal(sig, siglen, encoded, encoded_len, sk, optrand);
    free(encoded);
    return status;
}

PQMAGIC_EXPORT int crypto_sign_verify_ctx(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context,
        size_t context_len, const uint8_t *pk)
{
    uint8_t *encoded;
    size_t encoded_len;
    int status;
    if (sig == NULL || siglen != SPX_BYTES || pk == NULL ||
        pqmagic_encode_sign_context(&encoded, &encoded_len, m, mlen,
                                    context, context_len) != 0) return -1;
    status = crypto_sign_verify_internal(sig, siglen, encoded, encoded_len, pk);
    free(encoded);
    return status;
}

PQMAGIC_EXPORT int crypto_sign_signature(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *sk)
{
    return crypto_sign_signature_ctx(sig, siglen, m, mlen, NULL, 0, sk);
}

PQMAGIC_EXPORT int crypto_sign_verify(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *pk)
{
    return crypto_sign_verify_ctx(sig, siglen, m, mlen, NULL, 0, pk);
}

PQMAGIC_EXPORT int crypto_sign_ctx(unsigned char *sm, unsigned long long *smlen,
        const unsigned char *m, unsigned long long mlen,
        const unsigned char *context, size_t context_len, const unsigned char *sk)
{
    size_t siglen = 0;
    if (smlen == NULL) return -1;
    *smlen = 0;
    if (sm == NULL || sk == NULL || (mlen != 0 && m == NULL) ||
        context_len > 255 || (context_len != 0 && context == NULL) ||
        mlen > SIZE_MAX - SPX_BYTES || mlen > SIZE_MAX - 2 - context_len ||
        mlen > ULLONG_MAX - SPX_BYTES) return -1;
    /* Move first so sm == m is supported without overwriting the message. */
    if (mlen != 0) memmove(sm + SPX_BYTES, m, (size_t)mlen);
    if (crypto_sign_signature_ctx(sm, &siglen, sm + SPX_BYTES, (size_t)mlen,
                                  context, context_len, sk) != 0) return -1;
    *smlen = siglen + mlen;
    return 0;
}

PQMAGIC_EXPORT int crypto_sign_open_ctx(unsigned char *m, unsigned long long *mlen,
        const unsigned char *sm, unsigned long long smlen,
        const unsigned char *context, size_t context_len, const unsigned char *pk)
{
    size_t message_len;
    if (mlen == NULL) return -1;
    *mlen = 0;
    if (sm == NULL || pk == NULL || smlen < SPX_BYTES || smlen > SIZE_MAX ||
        context_len > 255 || (context_len != 0 && context == NULL)) return -1;
    message_len = (size_t)smlen - SPX_BYTES;
    if (message_len != 0 && m == NULL) return -1;
    if (crypto_sign_verify_ctx(sm, SPX_BYTES, sm + SPX_BYTES, message_len,
                               context, context_len, pk) != 0) {
        if (message_len != 0) memset(m, 0, message_len);
        return -1;
    }
    if (message_len != 0) memmove(m, sm + SPX_BYTES, message_len);
    *mlen = message_len;
    return 0;
}

PQMAGIC_EXPORT int crypto_sign(unsigned char *sm, unsigned long long *smlen,
        const unsigned char *m, unsigned long long mlen, const unsigned char *sk)
{
    return crypto_sign_ctx(sm, smlen, m, mlen, NULL, 0, sk);
}

PQMAGIC_EXPORT int crypto_sign_open(unsigned char *m, unsigned long long *mlen,
        const unsigned char *sm, unsigned long long smlen, const unsigned char *pk)
{
    return crypto_sign_open_ctx(m, mlen, sm, smlen, NULL, 0, pk);
}
