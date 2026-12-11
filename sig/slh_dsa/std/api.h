/*
 * Modified by PQMagic Dev Team:
 *   - 2026-11: Declare context-aware signing/verification and explicit
 *     internal entry points for raw-message operations.
 *
 * Original: sphincs/sphincsplus (https://github.com/sphincs/sphincsplus).
 * Upstream repository license expression:
 * (LicenseRef-SPHINCS-PLUS-Public-Domain OR CC0-1.0 OR 0BSD OR MIT-0)
 * AND MIT. Component-specific notices remain applicable.
 * License reference:
 * https://github.com/sphincs/sphincsplus/blob/7ec789ace6874d875f4bb84cb61b81155398167e/LICENSE
 */

#ifndef SPX_API_H
#define SPX_API_H

#include <stddef.h>
#include <stdint.h>

#include "params.h"

#define CRYPTO_ALGNAME "SLH-DSA"

#define CRYPTO_SECRETKEYBYTES SPX_SK_BYTES
#define CRYPTO_PUBLICKEYBYTES SPX_PK_BYTES
#define CRYPTO_BYTES SPX_BYTES
#define CRYPTO_SEEDBYTES 3*SPX_N

/*
 * Returns the length of a secret key, in bytes
 */
#define crypto_sign_secretkeybytes SPX_NAMESPACE(sign_secretkeybytes)
unsigned long long crypto_sign_secretkeybytes(void);

/*
 * Returns the length of a public key, in bytes
 */
#define crypto_sign_publickeybytes SPX_NAMESPACE(sign_publickeybytes)
unsigned long long crypto_sign_publickeybytes(void);

/*
 * Returns the length of a signature, in bytes
 */
#define crypto_sign_bytes SPX_NAMESPACE(sign_bytes)
unsigned long long crypto_sign_bytes(void);

/*
 * Returns the length of the seed required to generate a key pair, in bytes
 */
#define crypto_sign_seedbytes SPX_NAMESPACE(sign_seedbytes)
unsigned long long crypto_sign_seedbytes(void);

/*
 * Generates a SPHINCS+ key pair given a seed.
 * Format sk: [SK_SEED || SK_PRF || PUB_SEED || root]
 * Format pk: [PUB_SEED || root]
 */
#define crypto_sign_seed_keypair SPX_NAMESPACE(sign_seed_keypair)
int crypto_sign_seed_keypair(unsigned char *pk, unsigned char *sk,
                             const unsigned char *seed);

/*
 * Generates a SPHINCS+ key pair.
 * Format sk: [SK_SEED || SK_PRF || PUB_SEED || root]
 * Format pk: [PUB_SEED || root]
 */
#define crypto_sign_keypair SPX_NAMESPACE(sign_keypair)
int crypto_sign_keypair(unsigned char *pk, unsigned char *sk);

/**
 * Returns an array containing a detached signature.
 */
#define crypto_sign_signature SPX_NAMESPACE(sign_signature)
int crypto_sign_signature(uint8_t *sig, size_t *siglen,
                          const uint8_t *m, size_t mlen, const uint8_t *sk);

/**
 * Verifies a detached signature and message under a given public key.
 */
#define crypto_sign_verify SPX_NAMESPACE(sign_verify)
int crypto_sign_verify(const uint8_t *sig, size_t siglen,
                       const uint8_t *m, size_t mlen, const uint8_t *pk);

/**
 * Returns an array containing the signature followed by the message.
 */
#define crypto_sign SPX_NAMESPACE(sign)
int crypto_sign(unsigned char *sm, unsigned long long *smlen,
                const unsigned char *m, unsigned long long mlen,
                const unsigned char *sk);

/**
 * Verifies a given signature-message pair under a given public key.
 */
#define crypto_sign_open SPX_NAMESPACE(sign_open)
int crypto_sign_open(unsigned char *m, unsigned long long *mlen,
                     const unsigned char *sm, unsigned long long smlen,
                     const unsigned char *pk);

#define crypto_sign_signature_ctx SPX_NAMESPACE(sign_signature_ctx)
#define crypto_sign_verify_ctx SPX_NAMESPACE(sign_verify_ctx)
#define crypto_sign_ctx SPX_NAMESPACE(sign_ctx)
#define crypto_sign_open_ctx SPX_NAMESPACE(sign_open_ctx)
#define crypto_sign_signature_internal SPX_NAMESPACE(sign_signature_internal)
#define crypto_sign_verify_internal SPX_NAMESPACE(sign_verify_internal)
/* Pure encoding: 0x00 || context length || context || message (context <= 255 bytes).
 * The functions without _ctx use an empty context. Return 0 on success, -1 on failure.
 * SM3 and robust variants use this as a PQMagic extension.
 */
int crypto_sign_signature_ctx(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *sk);
int crypto_sign_verify_ctx(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *pk);
int crypto_sign_ctx(unsigned char *sm, unsigned long long *smlen,
        const unsigned char *m, unsigned long long mlen,
        const unsigned char *context, size_t context_len, const unsigned char *sk);
int crypto_sign_open_ctx(unsigned char *m, unsigned long long *mlen,
        const unsigned char *sm, unsigned long long smlen,
        const unsigned char *context, size_t context_len, const unsigned char *pk);
/* Raw internal input, without context encoding. optrand is SPX_N bytes;
 * NULL selects the deterministic PK.seed randomizer. Intended for KATs and
 * callers implementing their own explicit message encoding. */
int crypto_sign_signature_internal(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *optrand);
int crypto_sign_verify_internal(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *pk);

#endif
