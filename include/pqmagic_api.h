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

#ifndef PQMAGIC_API_H
#define PQMAGIC_API_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
    ML-DSA API START
*/

#define ML_DSA_44_PUBLICKEYBYTES   1312
#define ML_DSA_44_SECRETKEYBYTES   2560
#define ML_DSA_44_SIGBYTES         2420


// return 0 if success, or return error code (neg number).
int pqmagic_ml_dsa_44_std_keypair(unsigned char *pk, unsigned char *sk);

/*
 * Internal Method
 */
int pqmagic_ml_dsa_44_std_keypair_internal(
    unsigned char *pk, unsigned char *sk,
    unsigned char *keypair_coins);

// return 0 if success, or return error code (neg number).
int pqmagic_ml_dsa_44_std_signature(
    unsigned char *sig, size_t *siglen,
    const unsigned char *m, size_t mlen,
    const unsigned char *ctx, size_t ctx_len,
    const unsigned char *sk);

/*
 * Internal Method
 */
int pqmagic_ml_dsa_44_std_signature_internal(
    unsigned char *sig, size_t *siglen,
    const unsigned char *m, size_t mlen,
    unsigned char *sign_coins, const unsigned char *sk);

// return 0 if verification success, or return error code (neg number).
int pqmagic_ml_dsa_44_std_verify(
    const unsigned char *sig, size_t siglen,
    const unsigned char *m, size_t mlen,
    const unsigned char *ctx, size_t ctx_len,
    const unsigned char *pk);

/*
 * Internal Method
 */
int pqmagic_ml_dsa_44_std_verify_internal(
    const unsigned char *sig, size_t siglen,
    const unsigned char *m, size_t mlen,
    const unsigned char *pk);

// return 0 if success, or return error code (neg number).
// sm pointer to output signed message 
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_ml_dsa_44_std(
    unsigned char *sm, size_t *smlen,
    const unsigned char *m, size_t mlen,
    const unsigned char *ctx, size_t ctx_len,
    const unsigned char *sk);
// return 0 if verification success, or return error code (neg number).
// sm pointer to output signed message 
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_ml_dsa_44_std_open(
    unsigned char *m, size_t *mlen,
    const unsigned char *sm, size_t smlen,
    const unsigned char *ctx, size_t ctx_len,
    const unsigned char *pk);

#define ML_DSA_65_PUBLICKEYBYTES   1952
#define ML_DSA_65_SECRETKEYBYTES   4032
#define ML_DSA_65_SIGBYTES         3309

// return 0 if success, or return error code (neg number).
int pqmagic_ml_dsa_65_std_keypair(unsigned char *pk, unsigned char *sk);

/*
 * Internal Method
 */
int pqmagic_ml_dsa_65_std_keypair_internal(
    unsigned char *pk, unsigned char *sk,
    unsigned char *keypair_coins);

// return 0 if success, or return error code (neg number).
int pqmagic_ml_dsa_65_std_signature(
    unsigned char *sig, size_t *siglen,
    const unsigned char *m, size_t mlen,
    const unsigned char *ctx, size_t ctx_len,
    const unsigned char *sk);

/*
 * Internal Method
 */
int pqmagic_ml_dsa_65_std_signature_internal(
    unsigned char *sig, size_t *siglen,
    const unsigned char *m, size_t mlen,
    unsigned char *sign_coins, const unsigned char *sk);

// return 0 if verification success, or return error code (neg number).
int pqmagic_ml_dsa_65_std_verify(
    const unsigned char *sig, size_t siglen,
    const unsigned char *m, size_t mlen,
    const unsigned char *ctx, size_t ctx_len,
    const unsigned char *pk);

/*
 * Internal Method
 */
int pqmagic_ml_dsa_65_std_verify_internal(
    const unsigned char *sig, size_t siglen,
    const unsigned char *m, size_t mlen,
    const unsigned char *pk);

// return 0 if success, or return error code (neg number).
// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_ml_dsa_65_std(
    unsigned char *sm, size_t *smlen,
    const unsigned char *m, size_t mlen,
    const unsigned char *ctx, size_t ctx_len,
    const unsigned char *sk);
// return 0 if verification success, or return error code (neg number).
// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_ml_dsa_65_std_open(
    unsigned char *m, size_t *mlen,
    const unsigned char *sm, size_t smlen,
    const unsigned char *ctx, size_t ctx_len,
    const unsigned char *pk);


#define ML_DSA_87_PUBLICKEYBYTES   2592
#define ML_DSA_87_SECRETKEYBYTES   4896
#define ML_DSA_87_SIGBYTES         4627

// return 0 if success, or return error code (neg number).
int pqmagic_ml_dsa_87_std_keypair(unsigned char *pk, unsigned char *sk);

/*
 * Internal Method
 */
int pqmagic_ml_dsa_87_std_keypair_internal(
    unsigned char *pk, unsigned char *sk,
    unsigned char *keypair_coins);

// return 0 if success, or return error code (neg number).
int pqmagic_ml_dsa_87_std_signature(
    unsigned char *sig, size_t *siglen,
    const unsigned char *m, size_t mlen,
    const unsigned char *ctx, size_t ctx_len,
    const unsigned char *sk);

/*
 * Internal Method
 */
int pqmagic_ml_dsa_87_std_signature_internal(
    unsigned char *sig, size_t *siglen,
    const unsigned char *m, size_t mlen,
    unsigned char *sign_coins, const unsigned char *sk);

// return 0 if verification success, or return error code (neg number).
int pqmagic_ml_dsa_87_std_verify(
    const unsigned char *sig, size_t siglen,
    const unsigned char *m, size_t mlen,
    const unsigned char *ctx, size_t ctx_len,
    const unsigned char *pk);

/*
 * Internal Method
 */
int pqmagic_ml_dsa_87_std_verify_internal(
    const unsigned char *sig, size_t siglen,
    const unsigned char *m, size_t mlen,
    const unsigned char *pk);

// return 0 if success, or return error code (neg number).
// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_ml_dsa_87_std(
    unsigned char *sm, size_t *smlen,
    const unsigned char *m, size_t mlen,
    const unsigned char *ctx, size_t ctx_len,
    const unsigned char *sk);
// return 0 if verification success, or return error code (neg number).
// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_ml_dsa_87_std_open(
    unsigned char *m, size_t *mlen,
    const unsigned char *sm, size_t smlen,
    const unsigned char *ctx, size_t ctx_len,
    const unsigned char *pk);

/*
    ML-DSA API END
*/


/*
    SLH-DSA API START
    ALL USE SIMPLE THASH ACCORDING TO FIPS 205
*/

// ******************* SHA2 ****************** //

#define SLH_DSA_SHA2_128f_PUBLICKEYBYTES   32
#define SLH_DSA_SHA2_128f_SECRETKEYBYTES   64
#define SLH_DSA_SHA2_128f_SIGBYTES         17088

// return 0 if success, or return error code (neg number).
int pqmagic_slh_dsa_sha2_128f_simple_std_sign_keypair(unsigned char *pk, unsigned char *sk);

// return 0 if success, or return error code (neg number).
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_slh_dsa_sha2_128f_simple_std_sign_signature(unsigned char *sm, size_t *smlen,
                                                        const unsigned char *m, size_t mlen,
                                                        const unsigned char *sk);
// Return 0 for a valid signature, -1 for an invalid signature.
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_slh_dsa_sha2_128f_simple_std_sign_verify(const unsigned char *sm, size_t smlen,
                                                     const unsigned char *m, size_t mlen,
                                                     const unsigned char *pk);

// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_slh_dsa_sha2_128f_simple_std_sign(unsigned char *sm, unsigned long long *smlen,
                                              const unsigned char *m, unsigned long long mlen,
                                              const unsigned char *sk);
// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_slh_dsa_sha2_128f_simple_std_sign_open(unsigned char *m, unsigned long long *mlen,
                                                   const unsigned char *sm, unsigned long long smlen,
                                                   const unsigned char *pk);

/* Pure encoding: 0x00 || context length || context || message (context <= 255 bytes).
 * The functions without _ctx use an empty context. Return 0 on success, -1 on failure.
 */
int pqmagic_slh_dsa_sha2_128f_simple_std_sign_signature_ctx(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *sk);
int pqmagic_slh_dsa_sha2_128f_simple_std_sign_verify_ctx(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *pk);
int pqmagic_slh_dsa_sha2_128f_simple_std_sign_ctx(unsigned char *sm, unsigned long long *smlen,
        const unsigned char *m, unsigned long long mlen,
        const unsigned char *context, size_t context_len, const unsigned char *sk);
int pqmagic_slh_dsa_sha2_128f_simple_std_sign_open_ctx(unsigned char *m, unsigned long long *mlen,
        const unsigned char *sm, unsigned long long smlen,
        const unsigned char *context, size_t context_len, const unsigned char *pk);
/* Raw internal input, without context encoding. optrand is half the public-key size;
 * NULL selects the deterministic PK.seed randomizer. Intended for KATs and
 * callers implementing their own explicit message encoding. */
int pqmagic_slh_dsa_sha2_128f_simple_std_sign_signature_internal(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *optrand);
int pqmagic_slh_dsa_sha2_128f_simple_std_sign_verify_internal(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *pk);


#define SLH_DSA_SHA2_128s_PUBLICKEYBYTES   32
#define SLH_DSA_SHA2_128s_SECRETKEYBYTES   64
#define SLH_DSA_SHA2_128s_SIGBYTES         7856

// return 0 if success, or return error code (neg number).
int pqmagic_slh_dsa_sha2_128s_simple_std_sign_keypair(unsigned char *pk, unsigned char *sk);

// return 0 if success, or return error code (neg number).
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_slh_dsa_sha2_128s_simple_std_sign_signature(unsigned char *sm, size_t *smlen,
                                                        const unsigned char *m, size_t mlen,
                                                        const unsigned char *sk);
// Return 0 for a valid signature, -1 for an invalid signature.
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_slh_dsa_sha2_128s_simple_std_sign_verify(const unsigned char *sm, size_t smlen,
                                                     const unsigned char *m, size_t mlen,
                                                     const unsigned char *pk);

// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_slh_dsa_sha2_128s_simple_std_sign(unsigned char *sm, unsigned long long *smlen,
                                              const unsigned char *m, unsigned long long mlen,
                                              const unsigned char *sk);
// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_slh_dsa_sha2_128s_simple_std_sign_open(unsigned char *m, unsigned long long *mlen,
                                                   const unsigned char *sm, unsigned long long smlen,
                                                   const unsigned char *pk);

/* Pure encoding: 0x00 || context length || context || message (context <= 255 bytes).
 * The functions without _ctx use an empty context. Return 0 on success, -1 on failure.
 */
int pqmagic_slh_dsa_sha2_128s_simple_std_sign_signature_ctx(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *sk);
int pqmagic_slh_dsa_sha2_128s_simple_std_sign_verify_ctx(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *pk);
int pqmagic_slh_dsa_sha2_128s_simple_std_sign_ctx(unsigned char *sm, unsigned long long *smlen,
        const unsigned char *m, unsigned long long mlen,
        const unsigned char *context, size_t context_len, const unsigned char *sk);
int pqmagic_slh_dsa_sha2_128s_simple_std_sign_open_ctx(unsigned char *m, unsigned long long *mlen,
        const unsigned char *sm, unsigned long long smlen,
        const unsigned char *context, size_t context_len, const unsigned char *pk);
/* Raw internal input, without context encoding. optrand is half the public-key size;
 * NULL selects the deterministic PK.seed randomizer. Intended for KATs and
 * callers implementing their own explicit message encoding. */
int pqmagic_slh_dsa_sha2_128s_simple_std_sign_signature_internal(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *optrand);
int pqmagic_slh_dsa_sha2_128s_simple_std_sign_verify_internal(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *pk);


#define SLH_DSA_SHA2_192f_PUBLICKEYBYTES   48
#define SLH_DSA_SHA2_192f_SECRETKEYBYTES   96
#define SLH_DSA_SHA2_192f_SIGBYTES         35664

// return 0 if success, or return error code (neg number).
int pqmagic_slh_dsa_sha2_192f_simple_std_sign_keypair(unsigned char *pk, unsigned char *sk);

// return 0 if success, or return error code (neg number).
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_slh_dsa_sha2_192f_simple_std_sign_signature(unsigned char *sm, size_t *smlen,
                                                        const unsigned char *m, size_t mlen,
                                                        const unsigned char *sk);
// Return 0 for a valid signature, -1 for an invalid signature.
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_slh_dsa_sha2_192f_simple_std_sign_verify(const unsigned char *sm, size_t smlen,
                                                     const unsigned char *m, size_t mlen,
                                                     const unsigned char *pk);

// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_slh_dsa_sha2_192f_simple_std_sign(unsigned char *sm, unsigned long long *smlen,
                                              const unsigned char *m, unsigned long long mlen,
                                              const unsigned char *sk);
// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_slh_dsa_sha2_192f_simple_std_sign_open(unsigned char *m, unsigned long long *mlen,
                                                   const unsigned char *sm, unsigned long long smlen,
                                                   const unsigned char *pk);

/* Pure encoding: 0x00 || context length || context || message (context <= 255 bytes).
 * The functions without _ctx use an empty context. Return 0 on success, -1 on failure.
 */
int pqmagic_slh_dsa_sha2_192f_simple_std_sign_signature_ctx(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *sk);
int pqmagic_slh_dsa_sha2_192f_simple_std_sign_verify_ctx(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *pk);
int pqmagic_slh_dsa_sha2_192f_simple_std_sign_ctx(unsigned char *sm, unsigned long long *smlen,
        const unsigned char *m, unsigned long long mlen,
        const unsigned char *context, size_t context_len, const unsigned char *sk);
int pqmagic_slh_dsa_sha2_192f_simple_std_sign_open_ctx(unsigned char *m, unsigned long long *mlen,
        const unsigned char *sm, unsigned long long smlen,
        const unsigned char *context, size_t context_len, const unsigned char *pk);
/* Raw internal input, without context encoding. optrand is half the public-key size;
 * NULL selects the deterministic PK.seed randomizer. Intended for KATs and
 * callers implementing their own explicit message encoding. */
int pqmagic_slh_dsa_sha2_192f_simple_std_sign_signature_internal(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *optrand);
int pqmagic_slh_dsa_sha2_192f_simple_std_sign_verify_internal(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *pk);


#define SLH_DSA_SHA2_192s_PUBLICKEYBYTES   48
#define SLH_DSA_SHA2_192s_SECRETKEYBYTES   96
#define SLH_DSA_SHA2_192s_SIGBYTES         16224

// return 0 if success, or return error code (neg number).
int pqmagic_slh_dsa_sha2_192s_simple_std_sign_keypair(unsigned char *pk, unsigned char *sk);

// return 0 if success, or return error code (neg number).
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_slh_dsa_sha2_192s_simple_std_sign_signature(unsigned char *sm, size_t *smlen,
                                                        const unsigned char *m, size_t mlen,
                                                        const unsigned char *sk);
// Return 0 for a valid signature, -1 for an invalid signature.
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_slh_dsa_sha2_192s_simple_std_sign_verify(const unsigned char *sm, size_t smlen,
                                                     const unsigned char *m, size_t mlen,
                                                     const unsigned char *pk);

// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_slh_dsa_sha2_192s_simple_std_sign(unsigned char *sm, unsigned long long *smlen,
                                              const unsigned char *m, unsigned long long mlen,
                                              const unsigned char *sk);
// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_slh_dsa_sha2_192s_simple_std_sign_open(unsigned char *m, unsigned long long *mlen,
                                                   const unsigned char *sm, unsigned long long smlen,
                                                   const unsigned char *pk);

/* Pure encoding: 0x00 || context length || context || message (context <= 255 bytes).
 * The functions without _ctx use an empty context. Return 0 on success, -1 on failure.
 */
int pqmagic_slh_dsa_sha2_192s_simple_std_sign_signature_ctx(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *sk);
int pqmagic_slh_dsa_sha2_192s_simple_std_sign_verify_ctx(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *pk);
int pqmagic_slh_dsa_sha2_192s_simple_std_sign_ctx(unsigned char *sm, unsigned long long *smlen,
        const unsigned char *m, unsigned long long mlen,
        const unsigned char *context, size_t context_len, const unsigned char *sk);
int pqmagic_slh_dsa_sha2_192s_simple_std_sign_open_ctx(unsigned char *m, unsigned long long *mlen,
        const unsigned char *sm, unsigned long long smlen,
        const unsigned char *context, size_t context_len, const unsigned char *pk);
/* Raw internal input, without context encoding. optrand is half the public-key size;
 * NULL selects the deterministic PK.seed randomizer. Intended for KATs and
 * callers implementing their own explicit message encoding. */
int pqmagic_slh_dsa_sha2_192s_simple_std_sign_signature_internal(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *optrand);
int pqmagic_slh_dsa_sha2_192s_simple_std_sign_verify_internal(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *pk);


#define SLH_DSA_SHA2_256f_PUBLICKEYBYTES   64
#define SLH_DSA_SHA2_256f_SECRETKEYBYTES   128
#define SLH_DSA_SHA2_256f_SIGBYTES         49856

// return 0 if success, or return error code (neg number).
int pqmagic_slh_dsa_sha2_256f_simple_std_sign_keypair(unsigned char *pk, unsigned char *sk);

// return 0 if success, or return error code (neg number).
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_slh_dsa_sha2_256f_simple_std_sign_signature(unsigned char *sm, size_t *smlen,
                                                        const unsigned char *m, size_t mlen,
                                                        const unsigned char *sk);
// Return 0 for a valid signature, -1 for an invalid signature.
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_slh_dsa_sha2_256f_simple_std_sign_verify(const unsigned char *sm, size_t smlen,
                                                     const unsigned char *m, size_t mlen,
                                                     const unsigned char *pk);

// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_slh_dsa_sha2_256f_simple_std_sign(unsigned char *sm, unsigned long long *smlen,
                                              const unsigned char *m, unsigned long long mlen,
                                              const unsigned char *sk);
// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_slh_dsa_sha2_256f_simple_std_sign_open(unsigned char *m, unsigned long long *mlen,
                                                   const unsigned char *sm, unsigned long long smlen,
                                                   const unsigned char *pk);

/* Pure encoding: 0x00 || context length || context || message (context <= 255 bytes).
 * The functions without _ctx use an empty context. Return 0 on success, -1 on failure.
 */
int pqmagic_slh_dsa_sha2_256f_simple_std_sign_signature_ctx(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *sk);
int pqmagic_slh_dsa_sha2_256f_simple_std_sign_verify_ctx(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *pk);
int pqmagic_slh_dsa_sha2_256f_simple_std_sign_ctx(unsigned char *sm, unsigned long long *smlen,
        const unsigned char *m, unsigned long long mlen,
        const unsigned char *context, size_t context_len, const unsigned char *sk);
int pqmagic_slh_dsa_sha2_256f_simple_std_sign_open_ctx(unsigned char *m, unsigned long long *mlen,
        const unsigned char *sm, unsigned long long smlen,
        const unsigned char *context, size_t context_len, const unsigned char *pk);
/* Raw internal input, without context encoding. optrand is half the public-key size;
 * NULL selects the deterministic PK.seed randomizer. Intended for KATs and
 * callers implementing their own explicit message encoding. */
int pqmagic_slh_dsa_sha2_256f_simple_std_sign_signature_internal(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *optrand);
int pqmagic_slh_dsa_sha2_256f_simple_std_sign_verify_internal(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *pk);


#define SLH_DSA_SHA2_256s_PUBLICKEYBYTES   64
#define SLH_DSA_SHA2_256s_SECRETKEYBYTES   128
#define SLH_DSA_SHA2_256s_SIGBYTES         29792

// return 0 if success, or return error code (neg number).
int pqmagic_slh_dsa_sha2_256s_simple_std_sign_keypair(unsigned char *pk, unsigned char *sk);

// return 0 if success, or return error code (neg number).
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_slh_dsa_sha2_256s_simple_std_sign_signature(unsigned char *sm, size_t *smlen,
                                                        const unsigned char *m, size_t mlen,
                                                        const unsigned char *sk);
// Return 0 for a valid signature, -1 for an invalid signature.
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_slh_dsa_sha2_256s_simple_std_sign_verify(const unsigned char *sm, size_t smlen,
                                                     const unsigned char *m, size_t mlen,
                                                     const unsigned char *pk);

// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_slh_dsa_sha2_256s_simple_std_sign(unsigned char *sm, unsigned long long *smlen,
                                              const unsigned char *m, unsigned long long mlen,
                                              const unsigned char *sk);
// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_slh_dsa_sha2_256s_simple_std_sign_open(unsigned char *m, unsigned long long *mlen,
                                                   const unsigned char *sm, unsigned long long smlen,
                                                   const unsigned char *pk);

/* Pure encoding: 0x00 || context length || context || message (context <= 255 bytes).
 * The functions without _ctx use an empty context. Return 0 on success, -1 on failure.
 */
int pqmagic_slh_dsa_sha2_256s_simple_std_sign_signature_ctx(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *sk);
int pqmagic_slh_dsa_sha2_256s_simple_std_sign_verify_ctx(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *pk);
int pqmagic_slh_dsa_sha2_256s_simple_std_sign_ctx(unsigned char *sm, unsigned long long *smlen,
        const unsigned char *m, unsigned long long mlen,
        const unsigned char *context, size_t context_len, const unsigned char *sk);
int pqmagic_slh_dsa_sha2_256s_simple_std_sign_open_ctx(unsigned char *m, unsigned long long *mlen,
        const unsigned char *sm, unsigned long long smlen,
        const unsigned char *context, size_t context_len, const unsigned char *pk);
/* Raw internal input, without context encoding. optrand is half the public-key size;
 * NULL selects the deterministic PK.seed randomizer. Intended for KATs and
 * callers implementing their own explicit message encoding. */
int pqmagic_slh_dsa_sha2_256s_simple_std_sign_signature_internal(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *optrand);
int pqmagic_slh_dsa_sha2_256s_simple_std_sign_verify_internal(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *pk);


// ******************* SHA2 ****************** //


// ******************* SHAKE ****************** //

#define SLH_DSA_SHAKE_128f_PUBLICKEYBYTES   32
#define SLH_DSA_SHAKE_128f_SECRETKEYBYTES   64
#define SLH_DSA_SHAKE_128f_SIGBYTES         17088

// return 0 if success, or return error code (neg number).
int pqmagic_slh_dsa_shake_128f_simple_std_sign_keypair(unsigned char *pk, unsigned char *sk);

// return 0 if success, or return error code (neg number).
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_slh_dsa_shake_128f_simple_std_sign_signature(unsigned char *sm, size_t *smlen,
                                                         const unsigned char *m, size_t mlen,
                                                         const unsigned char *sk);
// Return 0 for a valid signature, -1 for an invalid signature.
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_slh_dsa_shake_128f_simple_std_sign_verify(const unsigned char *sm, size_t smlen,
                                                      const unsigned char *m, size_t mlen,
                                                      const unsigned char *pk);

// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_slh_dsa_shake_128f_simple_std_sign(unsigned char *sm, unsigned long long *smlen,
                                               const unsigned char *m, unsigned long long mlen,
                                               const unsigned char *sk);
// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_slh_dsa_shake_128f_simple_std_sign_open(unsigned char *m, unsigned long long *mlen,
                                                    const unsigned char *sm, unsigned long long smlen,
                                                    const unsigned char *pk);

/* Pure encoding: 0x00 || context length || context || message (context <= 255 bytes).
 * The functions without _ctx use an empty context. Return 0 on success, -1 on failure.
 */
int pqmagic_slh_dsa_shake_128f_simple_std_sign_signature_ctx(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *sk);
int pqmagic_slh_dsa_shake_128f_simple_std_sign_verify_ctx(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *pk);
int pqmagic_slh_dsa_shake_128f_simple_std_sign_ctx(unsigned char *sm, unsigned long long *smlen,
        const unsigned char *m, unsigned long long mlen,
        const unsigned char *context, size_t context_len, const unsigned char *sk);
int pqmagic_slh_dsa_shake_128f_simple_std_sign_open_ctx(unsigned char *m, unsigned long long *mlen,
        const unsigned char *sm, unsigned long long smlen,
        const unsigned char *context, size_t context_len, const unsigned char *pk);
/* Raw internal input, without context encoding. optrand is half the public-key size;
 * NULL selects the deterministic PK.seed randomizer. Intended for KATs and
 * callers implementing their own explicit message encoding. */
int pqmagic_slh_dsa_shake_128f_simple_std_sign_signature_internal(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *optrand);
int pqmagic_slh_dsa_shake_128f_simple_std_sign_verify_internal(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *pk);


#define SLH_DSA_SHAKE_128s_PUBLICKEYBYTES   32
#define SLH_DSA_SHAKE_128s_SECRETKEYBYTES   64
#define SLH_DSA_SHAKE_128s_SIGBYTES         7856

// return 0 if success, or return error code (neg number).
int pqmagic_slh_dsa_shake_128s_simple_std_sign_keypair(unsigned char *pk, unsigned char *sk);

// return 0 if success, or return error code (neg number).
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_slh_dsa_shake_128s_simple_std_sign_signature(unsigned char *sm, size_t *smlen,
                                                         const unsigned char *m, size_t mlen,
                                                         const unsigned char *sk);
// Return 0 for a valid signature, -1 for an invalid signature.
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_slh_dsa_shake_128s_simple_std_sign_verify(const unsigned char *sm, size_t smlen,
                                                      const unsigned char *m, size_t mlen,
                                                      const unsigned char *pk);

// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_slh_dsa_shake_128s_simple_std_sign(unsigned char *sm, unsigned long long *smlen,
                                               const unsigned char *m, unsigned long long mlen,
                                               const unsigned char *sk);
// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_slh_dsa_shake_128s_simple_std_sign_open(unsigned char *m, unsigned long long *mlen,
                                                    const unsigned char *sm, unsigned long long smlen,
                                                    const unsigned char *pk);

/* Pure encoding: 0x00 || context length || context || message (context <= 255 bytes).
 * The functions without _ctx use an empty context. Return 0 on success, -1 on failure.
 */
int pqmagic_slh_dsa_shake_128s_simple_std_sign_signature_ctx(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *sk);
int pqmagic_slh_dsa_shake_128s_simple_std_sign_verify_ctx(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *pk);
int pqmagic_slh_dsa_shake_128s_simple_std_sign_ctx(unsigned char *sm, unsigned long long *smlen,
        const unsigned char *m, unsigned long long mlen,
        const unsigned char *context, size_t context_len, const unsigned char *sk);
int pqmagic_slh_dsa_shake_128s_simple_std_sign_open_ctx(unsigned char *m, unsigned long long *mlen,
        const unsigned char *sm, unsigned long long smlen,
        const unsigned char *context, size_t context_len, const unsigned char *pk);
/* Raw internal input, without context encoding. optrand is half the public-key size;
 * NULL selects the deterministic PK.seed randomizer. Intended for KATs and
 * callers implementing their own explicit message encoding. */
int pqmagic_slh_dsa_shake_128s_simple_std_sign_signature_internal(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *optrand);
int pqmagic_slh_dsa_shake_128s_simple_std_sign_verify_internal(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *pk);


#define SLH_DSA_SHAKE_192f_PUBLICKEYBYTES   48
#define SLH_DSA_SHAKE_192f_SECRETKEYBYTES   96
#define SLH_DSA_SHAKE_192f_SIGBYTES         35664

// return 0 if success, or return error code (neg number).
int pqmagic_slh_dsa_shake_192f_simple_std_sign_keypair(unsigned char *pk, unsigned char *sk);

// return 0 if success, or return error code (neg number).
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_slh_dsa_shake_192f_simple_std_sign_signature(unsigned char *sm, size_t *smlen,
                                                         const unsigned char *m, size_t mlen,
                                                         const unsigned char *sk);
// Return 0 for a valid signature, -1 for an invalid signature.
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_slh_dsa_shake_192f_simple_std_sign_verify(const unsigned char *sm, size_t smlen,
                                                      const unsigned char *m, size_t mlen,
                                                      const unsigned char *pk);

// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_slh_dsa_shake_192f_simple_std_sign(unsigned char *sm, unsigned long long *smlen,
                                               const unsigned char *m, unsigned long long mlen,
                                               const unsigned char *sk);
// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_slh_dsa_shake_192f_simple_std_sign_open(unsigned char *m, unsigned long long *mlen,
                                                    const unsigned char *sm, unsigned long long smlen,
                                                    const unsigned char *pk);

/* Pure encoding: 0x00 || context length || context || message (context <= 255 bytes).
 * The functions without _ctx use an empty context. Return 0 on success, -1 on failure.
 */
int pqmagic_slh_dsa_shake_192f_simple_std_sign_signature_ctx(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *sk);
int pqmagic_slh_dsa_shake_192f_simple_std_sign_verify_ctx(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *pk);
int pqmagic_slh_dsa_shake_192f_simple_std_sign_ctx(unsigned char *sm, unsigned long long *smlen,
        const unsigned char *m, unsigned long long mlen,
        const unsigned char *context, size_t context_len, const unsigned char *sk);
int pqmagic_slh_dsa_shake_192f_simple_std_sign_open_ctx(unsigned char *m, unsigned long long *mlen,
        const unsigned char *sm, unsigned long long smlen,
        const unsigned char *context, size_t context_len, const unsigned char *pk);
/* Raw internal input, without context encoding. optrand is half the public-key size;
 * NULL selects the deterministic PK.seed randomizer. Intended for KATs and
 * callers implementing their own explicit message encoding. */
int pqmagic_slh_dsa_shake_192f_simple_std_sign_signature_internal(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *optrand);
int pqmagic_slh_dsa_shake_192f_simple_std_sign_verify_internal(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *pk);


#define SLH_DSA_SHAKE_192s_PUBLICKEYBYTES   48
#define SLH_DSA_SHAKE_192s_SECRETKEYBYTES   96
#define SLH_DSA_SHAKE_192s_SIGBYTES         16224

// return 0 if success, or return error code (neg number).
int pqmagic_slh_dsa_shake_192s_simple_std_sign_keypair(unsigned char *pk, unsigned char *sk);

// return 0 if success, or return error code (neg number).
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_slh_dsa_shake_192s_simple_std_sign_signature(unsigned char *sm, size_t *smlen,
                                                         const unsigned char *m, size_t mlen,
                                                         const unsigned char *sk);
// Return 0 for a valid signature, -1 for an invalid signature.
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_slh_dsa_shake_192s_simple_std_sign_verify(const unsigned char *sm, size_t smlen,
                                                      const unsigned char *m, size_t mlen,
                                                      const unsigned char *pk);

// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_slh_dsa_shake_192s_simple_std_sign(unsigned char *sm, unsigned long long *smlen,
                                               const unsigned char *m, unsigned long long mlen,
                                               const unsigned char *sk);
// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_slh_dsa_shake_192s_simple_std_sign_open(unsigned char *m, unsigned long long *mlen,
                                                    const unsigned char *sm, unsigned long long smlen,
                                                    const unsigned char *pk);

/* Pure encoding: 0x00 || context length || context || message (context <= 255 bytes).
 * The functions without _ctx use an empty context. Return 0 on success, -1 on failure.
 */
int pqmagic_slh_dsa_shake_192s_simple_std_sign_signature_ctx(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *sk);
int pqmagic_slh_dsa_shake_192s_simple_std_sign_verify_ctx(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *pk);
int pqmagic_slh_dsa_shake_192s_simple_std_sign_ctx(unsigned char *sm, unsigned long long *smlen,
        const unsigned char *m, unsigned long long mlen,
        const unsigned char *context, size_t context_len, const unsigned char *sk);
int pqmagic_slh_dsa_shake_192s_simple_std_sign_open_ctx(unsigned char *m, unsigned long long *mlen,
        const unsigned char *sm, unsigned long long smlen,
        const unsigned char *context, size_t context_len, const unsigned char *pk);
/* Raw internal input, without context encoding. optrand is half the public-key size;
 * NULL selects the deterministic PK.seed randomizer. Intended for KATs and
 * callers implementing their own explicit message encoding. */
int pqmagic_slh_dsa_shake_192s_simple_std_sign_signature_internal(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *optrand);
int pqmagic_slh_dsa_shake_192s_simple_std_sign_verify_internal(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *pk);


#define SLH_DSA_SHAKE_256f_PUBLICKEYBYTES   64
#define SLH_DSA_SHAKE_256f_SECRETKEYBYTES   128
#define SLH_DSA_SHAKE_256f_SIGBYTES         49856

// return 0 if success, or return error code (neg number).
int pqmagic_slh_dsa_shake_256f_simple_std_sign_keypair(unsigned char *pk, unsigned char *sk);

// return 0 if success, or return error code (neg number).
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_slh_dsa_shake_256f_simple_std_sign_signature(unsigned char *sm, size_t *smlen,
                                                         const unsigned char *m, size_t mlen,
                                                         const unsigned char *sk);
// Return 0 for a valid signature, -1 for an invalid signature.
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_slh_dsa_shake_256f_simple_std_sign_verify(const unsigned char *sm, size_t smlen,
                                                      const unsigned char *m, size_t mlen,
                                                      const unsigned char *pk);

// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_slh_dsa_shake_256f_simple_std_sign(unsigned char *sm, unsigned long long *smlen,
                                               const unsigned char *m, unsigned long long mlen,
                                               const unsigned char *sk);
// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_slh_dsa_shake_256f_simple_std_sign_open(unsigned char *m, unsigned long long *mlen,
                                                    const unsigned char *sm, unsigned long long smlen,
                                                    const unsigned char *pk);

/* Pure encoding: 0x00 || context length || context || message (context <= 255 bytes).
 * The functions without _ctx use an empty context. Return 0 on success, -1 on failure.
 */
int pqmagic_slh_dsa_shake_256f_simple_std_sign_signature_ctx(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *sk);
int pqmagic_slh_dsa_shake_256f_simple_std_sign_verify_ctx(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *pk);
int pqmagic_slh_dsa_shake_256f_simple_std_sign_ctx(unsigned char *sm, unsigned long long *smlen,
        const unsigned char *m, unsigned long long mlen,
        const unsigned char *context, size_t context_len, const unsigned char *sk);
int pqmagic_slh_dsa_shake_256f_simple_std_sign_open_ctx(unsigned char *m, unsigned long long *mlen,
        const unsigned char *sm, unsigned long long smlen,
        const unsigned char *context, size_t context_len, const unsigned char *pk);
/* Raw internal input, without context encoding. optrand is half the public-key size;
 * NULL selects the deterministic PK.seed randomizer. Intended for KATs and
 * callers implementing their own explicit message encoding. */
int pqmagic_slh_dsa_shake_256f_simple_std_sign_signature_internal(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *optrand);
int pqmagic_slh_dsa_shake_256f_simple_std_sign_verify_internal(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *pk);


#define SLH_DSA_SHAKE_256s_PUBLICKEYBYTES   64
#define SLH_DSA_SHAKE_256s_SECRETKEYBYTES   128
#define SLH_DSA_SHAKE_256s_SIGBYTES         29792

// return 0 if success, or return error code (neg number).
int pqmagic_slh_dsa_shake_256s_simple_std_sign_keypair(unsigned char *pk, unsigned char *sk);

// return 0 if success, or return error code (neg number).
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_slh_dsa_shake_256s_simple_std_sign_signature(unsigned char *sm, size_t *smlen,
                                                         const unsigned char *m, size_t mlen,
                                                         const unsigned char *sk);
// Return 0 for a valid signature, -1 for an invalid signature.
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_slh_dsa_shake_256s_simple_std_sign_verify(const unsigned char *sm, size_t smlen,
                                                      const unsigned char *m, size_t mlen,
                                                      const unsigned char *pk);

// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_slh_dsa_shake_256s_simple_std_sign(unsigned char *sm, unsigned long long *smlen,
                                               const unsigned char *m, unsigned long long mlen,
                                               const unsigned char *sk);
// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_slh_dsa_shake_256s_simple_std_sign_open(unsigned char *m, unsigned long long *mlen,
                                                    const unsigned char *sm, unsigned long long smlen,
                                                    const unsigned char *pk);

/* Pure encoding: 0x00 || context length || context || message (context <= 255 bytes).
 * The functions without _ctx use an empty context. Return 0 on success, -1 on failure.
 */
int pqmagic_slh_dsa_shake_256s_simple_std_sign_signature_ctx(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *sk);
int pqmagic_slh_dsa_shake_256s_simple_std_sign_verify_ctx(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *pk);
int pqmagic_slh_dsa_shake_256s_simple_std_sign_ctx(unsigned char *sm, unsigned long long *smlen,
        const unsigned char *m, unsigned long long mlen,
        const unsigned char *context, size_t context_len, const unsigned char *sk);
int pqmagic_slh_dsa_shake_256s_simple_std_sign_open_ctx(unsigned char *m, unsigned long long *mlen,
        const unsigned char *sm, unsigned long long smlen,
        const unsigned char *context, size_t context_len, const unsigned char *pk);
/* Raw internal input, without context encoding. optrand is half the public-key size;
 * NULL selects the deterministic PK.seed randomizer. Intended for KATs and
 * callers implementing their own explicit message encoding. */
int pqmagic_slh_dsa_shake_256s_simple_std_sign_signature_internal(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *optrand);
int pqmagic_slh_dsa_shake_256s_simple_std_sign_verify_internal(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *pk);


// ******************* SHAKE ****************** //

// ******************* SM3 ****************** //

#define SLH_DSA_SM3_128f_PUBLICKEYBYTES   32
#define SLH_DSA_SM3_128f_SECRETKEYBYTES   64
#define SLH_DSA_SM3_128f_SIGBYTES         17088

// return 0 if success, or return error code (neg number).
int pqmagic_slh_dsa_sm3_128f_simple_std_sign_keypair(unsigned char *pk, unsigned char *sk);

// return 0 if success, or return error code (neg number).
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_slh_dsa_sm3_128f_simple_std_sign_signature(unsigned char *sm, size_t *smlen,
                                                       const unsigned char *m, size_t mlen,
                                                       const unsigned char *sk);
// Return 0 for a valid signature, -1 for an invalid signature.
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_slh_dsa_sm3_128f_simple_std_sign_verify(const unsigned char *sm, size_t smlen,
                                                    const unsigned char *m, size_t mlen,
                                                    const unsigned char *pk);

// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_slh_dsa_sm3_128f_simple_std_sign(unsigned char *sm, unsigned long long *smlen,
                                             const unsigned char *m, unsigned long long mlen,
                                             const unsigned char *sk);
// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_slh_dsa_sm3_128f_simple_std_sign_open(unsigned char *m, unsigned long long *mlen,
                                                  const unsigned char *sm, unsigned long long smlen,
                                                  const unsigned char *pk);

/* Pure encoding: 0x00 || context length || context || message (context <= 255 bytes).
 * The functions without _ctx use an empty context. Return 0 on success, -1 on failure.
 */
int pqmagic_slh_dsa_sm3_128f_simple_std_sign_signature_ctx(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *sk);
int pqmagic_slh_dsa_sm3_128f_simple_std_sign_verify_ctx(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *pk);
int pqmagic_slh_dsa_sm3_128f_simple_std_sign_ctx(unsigned char *sm, unsigned long long *smlen,
        const unsigned char *m, unsigned long long mlen,
        const unsigned char *context, size_t context_len, const unsigned char *sk);
int pqmagic_slh_dsa_sm3_128f_simple_std_sign_open_ctx(unsigned char *m, unsigned long long *mlen,
        const unsigned char *sm, unsigned long long smlen,
        const unsigned char *context, size_t context_len, const unsigned char *pk);
/* Raw internal input, without context encoding. optrand is half the public-key size;
 * NULL selects the deterministic PK.seed randomizer. Intended for KATs and
 * callers implementing their own explicit message encoding. */
int pqmagic_slh_dsa_sm3_128f_simple_std_sign_signature_internal(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *optrand);
int pqmagic_slh_dsa_sm3_128f_simple_std_sign_verify_internal(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *pk);


#define SLH_DSA_SM3_128s_PUBLICKEYBYTES   32
#define SLH_DSA_SM3_128s_SECRETKEYBYTES   64
#define SLH_DSA_SM3_128s_SIGBYTES         7856

// return 0 if success, or return error code (neg number).
int pqmagic_slh_dsa_sm3_128s_simple_std_sign_keypair(unsigned char *pk, unsigned char *sk);

// return 0 if success, or return error code (neg number).
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_slh_dsa_sm3_128s_simple_std_sign_signature(unsigned char *sm, size_t *smlen,
                                                       const unsigned char *m, size_t mlen,
                                                       const unsigned char *sk);
// Return 0 for a valid signature, -1 for an invalid signature.
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_slh_dsa_sm3_128s_simple_std_sign_verify(const unsigned char *sm, size_t smlen,
                                                    const unsigned char *m, size_t mlen,
                                                    const unsigned char *pk);

// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_slh_dsa_sm3_128s_simple_std_sign(unsigned char *sm, unsigned long long *smlen,
                                             const unsigned char *m, unsigned long long mlen,
                                             const unsigned char *sk);
// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_slh_dsa_sm3_128s_simple_std_sign_open(unsigned char *m, unsigned long long *mlen,
                                                  const unsigned char *sm, unsigned long long smlen,
                                                  const unsigned char *pk);

/* Pure encoding: 0x00 || context length || context || message (context <= 255 bytes).
 * The functions without _ctx use an empty context. Return 0 on success, -1 on failure.
 */
int pqmagic_slh_dsa_sm3_128s_simple_std_sign_signature_ctx(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *sk);
int pqmagic_slh_dsa_sm3_128s_simple_std_sign_verify_ctx(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *pk);
int pqmagic_slh_dsa_sm3_128s_simple_std_sign_ctx(unsigned char *sm, unsigned long long *smlen,
        const unsigned char *m, unsigned long long mlen,
        const unsigned char *context, size_t context_len, const unsigned char *sk);
int pqmagic_slh_dsa_sm3_128s_simple_std_sign_open_ctx(unsigned char *m, unsigned long long *mlen,
        const unsigned char *sm, unsigned long long smlen,
        const unsigned char *context, size_t context_len, const unsigned char *pk);
/* Raw internal input, without context encoding. optrand is half the public-key size;
 * NULL selects the deterministic PK.seed randomizer. Intended for KATs and
 * callers implementing their own explicit message encoding. */
int pqmagic_slh_dsa_sm3_128s_simple_std_sign_signature_internal(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *optrand);
int pqmagic_slh_dsa_sm3_128s_simple_std_sign_verify_internal(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *pk);


// ******************* SM3 ****************** //

/*
    SLH-DSA API END
*/



/*
    AIGIS_SIG API START
*/

#define AIGIS_SIG1_PUBLICKEYBYTES   1056
#define AIGIS_SIG1_SECRETKEYBYTES   2448
#define AIGIS_SIG1_SIGBYTES         1852

// return 0 if success, or return error code (neg number).
int pqmagic_aigis_sig1_std_keypair(unsigned char *pk, unsigned char *sk);

/*
 * Internal Method
 */
int pqmagic_aigis_sig1_std_keypair_internal(
    unsigned char *pk, unsigned char *sk,
    unsigned char *keypair_coins);

// return 0 if success, or return error code (neg number).
int pqmagic_aigis_sig1_std_signature(
    unsigned char *sig, size_t *siglen,
    const unsigned char *m, size_t mlen,
    const unsigned char *ctx, size_t ctx_len,
    const unsigned char *sk);

/*
 * Internal Method
 */
int pqmagic_aigis_sig1_std_signature_internal(
    unsigned char *sig, size_t *siglen,
    const unsigned char *m, size_t mlen,
    const unsigned char *sk);

// return 0 if verification success, or return error code (neg number).
int pqmagic_aigis_sig1_std_verify(
    const unsigned char *sig, size_t siglen,
    const unsigned char *m, size_t mlen,
    const unsigned char *ctx, size_t ctx_len,
    const unsigned char *pk);

/*
 * Internal Method
 */
int pqmagic_aigis_sig1_std_verify_internal(
    const unsigned char *sig, size_t siglen,
    const unsigned char *m, size_t mlen,
    const unsigned char *pk);

// return 0 if success, or return error code (neg number).
// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_aigis_sig1_std(
    unsigned char *sm, size_t *smlen,
    const unsigned char *m, size_t mlen,
    const unsigned char *ctx, size_t ctx_len,
    const unsigned char *sk);

// return 0 if verification success, or return error code (neg number).
// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_aigis_sig1_std_open(
    unsigned char *m, size_t *mlen,
    const unsigned char *sm, size_t smlen,
    const unsigned char *ctx, size_t ctx_len,
    const unsigned char *pk);

#define AIGIS_SIG2_PUBLICKEYBYTES   1312
#define AIGIS_SIG2_SECRETKEYBYTES   3376
#define AIGIS_SIG2_SIGBYTES         2445

// return 0 if success, or return error code (neg number).
int pqmagic_aigis_sig2_std_keypair(unsigned char *pk, unsigned char *sk);

/*
 * Internal Method
 */
int pqmagic_aigis_sig2_std_keypair_internal(
    unsigned char *pk, unsigned char *sk,
    unsigned char *keypair_coins);

// return 0 if success, or return error code (neg number).
int pqmagic_aigis_sig2_std_signature(
    unsigned char *sig, size_t *siglen,
    const unsigned char *m, size_t mlen,
    const unsigned char *ctx, size_t ctx_len,
    const unsigned char *sk);

/*
 * Internal Method
 */
int pqmagic_aigis_sig2_std_signature_internal(
    unsigned char *sig, size_t *siglen,
    const unsigned char *m, size_t mlen,
    const unsigned char *sk);

// return 0 if verification success, or return error code (neg number).
int pqmagic_aigis_sig2_std_verify(
    const unsigned char *sig, size_t siglen,
    const unsigned char *m, size_t mlen,
    const unsigned char *ctx, size_t ctx_len,
    const unsigned char *pk);

/*
 * Internal Method
 */
int pqmagic_aigis_sig2_std_verify_internal(
    const unsigned char *sig, size_t siglen,
    const unsigned char *m, size_t mlen,
    const unsigned char *pk);

// return 0 if success, or return error code (neg number).
// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_aigis_sig2_std(
    unsigned char *sm, size_t *smlen,
    const unsigned char *m, size_t mlen,
    const unsigned char *ctx, size_t ctx_len,
    const unsigned char *sk);

// return 0 if verification success, or return error code (neg number).
// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_aigis_sig2_std_open(
    unsigned char *m, size_t *mlen,
    const unsigned char *sm, size_t smlen,
    const unsigned char *ctx, size_t ctx_len,
    const unsigned char *pk);

#define AIGIS_SIG3_PUBLICKEYBYTES   1568
#define AIGIS_SIG3_SECRETKEYBYTES   3888
#define AIGIS_SIG3_SIGBYTES         3046

// return 0 if success, or return error code (neg number).
int pqmagic_aigis_sig3_std_keypair(unsigned char *pk, unsigned char *sk);

/*
 * Internal Method
 */
int pqmagic_aigis_sig3_std_keypair_internal(
    unsigned char *pk, unsigned char *sk,
    unsigned char *keypair_coins);

// return 0 if success, or return error code (neg number).
int pqmagic_aigis_sig3_std_signature(
    unsigned char *sig, size_t *siglen,
    const unsigned char *m, size_t mlen,
    const unsigned char *ctx, size_t ctx_len,
    const unsigned char *sk);

/*
 * Internal Method
 */
int pqmagic_aigis_sig3_std_signature_internal(
    unsigned char *sig, size_t *siglen,
    const unsigned char *m, size_t mlen,
    const unsigned char *sk);

// return 0 if verification success, or return error code (neg number).
int pqmagic_aigis_sig3_std_verify(
    const unsigned char *sig, size_t siglen,
    const unsigned char *m, size_t mlen,
    const unsigned char *ctx, size_t ctx_len,
    const unsigned char *pk);

/*
 * Internal Method
 */
int pqmagic_aigis_sig3_std_verify_internal(
    const unsigned char *sig, size_t siglen,
    const unsigned char *m, size_t mlen,
    const unsigned char *pk);

// return 0 if success, or return error code (neg number).
// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_aigis_sig3_std(
    unsigned char *sm, size_t *smlen,
    const unsigned char *m, size_t mlen,
    const unsigned char *ctx, size_t ctx_len,
    const unsigned char *sk);

// return 0 if verification success, or return error code (neg number).
// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_aigis_sig3_std_open(
    unsigned char *m, size_t *mlen,
    const unsigned char *sm, size_t smlen,
    const unsigned char *ctx, size_t ctx_len,
    const unsigned char *pk);

/*
    AIGIS_SIG API END
*/


/*
    DILITHIUM API START
*/

#define DILITHIUM2_PUBLICKEYBYTES   1312
#define DILITHIUM2_SECRETKEYBYTES   2528
#define DILITHIUM2_SIGBYTES         2420

// return 0 if success, or return error code (neg number).
int pqmagic_dilithium2_std_keypair(unsigned char *pk, unsigned char *sk);

/*
 * Internal Method
 */
int pqmagic_dilithium2_std_keypair_internal(
    unsigned char *pk, unsigned char *sk,
    unsigned char *keypair_coins);

// return 0 if success, or return error code (neg number).
int pqmagic_dilithium2_std_signature(
    unsigned char *sig, size_t *siglen,
    const unsigned char *m, size_t mlen,
    const unsigned char *sk);

/*
 * Internal Method
 */
int pqmagic_dilithium2_std_signature_internal(
    unsigned char *sig, size_t *siglen,
    const unsigned char *m, size_t mlen,
    unsigned char *sign_coins, const unsigned char *sk);

// return 0 if verification success, or return error code (neg number).
int pqmagic_dilithium2_std_verify(
    const unsigned char *sig, size_t siglen,
    const unsigned char *m, size_t mlen,
    const unsigned char *pk);

// return 0 if success, or return error code (neg number).
// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_dilithium2_std(
    unsigned char *sm, size_t *smlen,
    const unsigned char *m, size_t mlen,
    const unsigned char *sk);
// return 0 if verification success, or return error code (neg number).
// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_dilithium2_std_open(
    unsigned char *m, size_t *mlen,
    const unsigned char *sm, size_t smlen,
    const unsigned char *pk);

#define DILITHIUM3_PUBLICKEYBYTES   1952
#define DILITHIUM3_SECRETKEYBYTES   4000
#define DILITHIUM3_SIGBYTES         3293

// return 0 if success, or return error code (neg number).
int pqmagic_dilithium3_std_keypair(unsigned char *pk, unsigned char *sk);

/*
 * Internal Method
 */
int pqmagic_dilithium3_std_keypair_internal(
    unsigned char *pk, unsigned char *sk,
    unsigned char *keypair_coins);

// return 0 if success, or return error code (neg number).
int pqmagic_dilithium3_std_signature(
    unsigned char *sig, size_t *siglen,
    const unsigned char *m, size_t mlen,
    const unsigned char *sk);

/*
 * Internal Method
 */
int pqmagic_dilithium3_std_signature_internal(
    unsigned char *sig, size_t *siglen,
    const unsigned char *m, size_t mlen,
    unsigned char *sign_coins, const unsigned char *sk);

// return 0 if verification success, or return error code (neg number).
int pqmagic_dilithium3_std_verify(
    const unsigned char *sig, size_t siglen,
    const unsigned char *m, size_t mlen,
    const unsigned char *pk);

// return 0 if success, or return error code (neg number).
// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_dilithium3_std(
    unsigned char *sm, size_t *smlen,
    const unsigned char *m, size_t mlen,
    const unsigned char *sk);
// return 0 if verification success, or return error code (neg number).
// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_dilithium3_std_open(
    unsigned char *m, size_t *mlen,
    const unsigned char *sm, size_t smlen,
    const unsigned char *pk);


#define DILITHIUM5_PUBLICKEYBYTES   2592
#define DILITHIUM5_SECRETKEYBYTES   4864
#define DILITHIUM5_SIGBYTES         4595

// return 0 if success, or return error code (neg number).
int pqmagic_dilithium5_std_keypair(unsigned char *pk, unsigned char *sk);

/*
 * Internal Method
 */
int pqmagic_dilithium5_std_keypair_internal(
    unsigned char *pk, unsigned char *sk,
    unsigned char *keypair_coins);

// return 0 if success, or return error code (neg number).
int pqmagic_dilithium5_std_signature(
    unsigned char *sig, size_t *siglen,
    const unsigned char *m, size_t mlen,
    const unsigned char *sk);

/*
 * Internal Method
 */
int pqmagic_dilithium5_std_signature_internal(
    unsigned char *sig, size_t *siglen,
    const unsigned char *m, size_t mlen,
    unsigned char *sign_coins, const unsigned char *sk);

// return 0 if verification success, or return error code (neg number).
int pqmagic_dilithium5_std_verify(
    const unsigned char *sig, size_t siglen,
    const unsigned char *m, size_t mlen,
    const unsigned char *pk);

// return 0 if success, or return error code (neg number).
// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_dilithium5_std(
    unsigned char *sm, size_t *smlen,
    const unsigned char *m, size_t mlen,
    const unsigned char *sk);
// return 0 if verification success, or return error code (neg number).
// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_dilithium5_std_open(
    unsigned char *m, size_t *mlen,
    const unsigned char *sm, size_t smlen,
    const unsigned char *pk);

/*
    DILITHIUM API END
*/


/*
    SPHINCS-Alpha API START
    ALL USE SIMPLE THASH.
*/

// ******************* SHA2 ****************** //

#define SPHINCS_A_SHA2_128f_PUBLICKEYBYTES   32
#define SPHINCS_A_SHA2_128f_SECRETKEYBYTES   64
#define SPHINCS_A_SHA2_128f_SIGBYTES         16720

// return 0 if success, or return error code (neg number).
int pqmagic_sphincs_a_sha2_128f_simple_std_sign_keypair(unsigned char *pk, unsigned char *sk);

// return 0 if success, or return error code (neg number).
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_sphincs_a_sha2_128f_simple_std_sign_signature(unsigned char *sm, size_t *smlen,
                                                          const unsigned char *m, size_t mlen,
                                                          const unsigned char *sk);
// Return 0 for a valid signature, -1 for an invalid signature.
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_sphincs_a_sha2_128f_simple_std_sign_verify(const unsigned char *sm, size_t smlen,
                                                       const unsigned char *m, size_t mlen,
                                                       const unsigned char *pk);

// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_sphincs_a_sha2_128f_simple_std_sign(unsigned char *sm, unsigned long long *smlen,
                                                const unsigned char *m, unsigned long long mlen,
                                                const unsigned char *sk);
// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_sphincs_a_sha2_128f_simple_std_sign_open(unsigned char *m, unsigned long long *mlen,
                                                     const unsigned char *sm, unsigned long long smlen,
                                                     const unsigned char *pk);

/* Pure encoding: 0x00 || context length || context || message (context <= 255 bytes).
 * The functions without _ctx use an empty context. Return 0 on success, -1 on failure.
 * Alpha uses this as a PQMagic extension, not as part of its NIST submission.
 */
int pqmagic_sphincs_a_sha2_128f_simple_std_sign_signature_ctx(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *sk);
int pqmagic_sphincs_a_sha2_128f_simple_std_sign_verify_ctx(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *pk);
int pqmagic_sphincs_a_sha2_128f_simple_std_sign_ctx(unsigned char *sm, unsigned long long *smlen,
        const unsigned char *m, unsigned long long mlen,
        const unsigned char *context, size_t context_len, const unsigned char *sk);
int pqmagic_sphincs_a_sha2_128f_simple_std_sign_open_ctx(unsigned char *m, unsigned long long *mlen,
        const unsigned char *sm, unsigned long long smlen,
        const unsigned char *context, size_t context_len, const unsigned char *pk);
/* Raw internal input, without context encoding. optrand is half the public-key size;
 * NULL selects the deterministic PK.seed randomizer. Intended for KATs and
 * callers implementing their own explicit message encoding. */
int pqmagic_sphincs_a_sha2_128f_simple_std_sign_signature_internal(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *optrand);
int pqmagic_sphincs_a_sha2_128f_simple_std_sign_verify_internal(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *pk);


#define SPHINCS_A_SHA2_128s_PUBLICKEYBYTES   32
#define SPHINCS_A_SHA2_128s_SECRETKEYBYTES   64
#define SPHINCS_A_SHA2_128s_SIGBYTES         6880

// return 0 if success, or return error code (neg number).
int pqmagic_sphincs_a_sha2_128s_simple_std_sign_keypair(unsigned char *pk, unsigned char *sk);

// return 0 if success, or return error code (neg number).
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_sphincs_a_sha2_128s_simple_std_sign_signature(unsigned char *sm, size_t *smlen,
                                                          const unsigned char *m, size_t mlen,
                                                          const unsigned char *sk);
// Return 0 for a valid signature, -1 for an invalid signature.
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_sphincs_a_sha2_128s_simple_std_sign_verify(const unsigned char *sm, size_t smlen,
                                                       const unsigned char *m, size_t mlen,
                                                       const unsigned char *pk);

// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_sphincs_a_sha2_128s_simple_std_sign(unsigned char *sm, unsigned long long *smlen,
                                                const unsigned char *m, unsigned long long mlen,
                                                const unsigned char *sk);
// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_sphincs_a_sha2_128s_simple_std_sign_open(unsigned char *m, unsigned long long *mlen,
                                                     const unsigned char *sm, unsigned long long smlen,
                                                     const unsigned char *pk);

/* Pure encoding: 0x00 || context length || context || message (context <= 255 bytes).
 * The functions without _ctx use an empty context. Return 0 on success, -1 on failure.
 * Alpha uses this as a PQMagic extension, not as part of its NIST submission.
 */
int pqmagic_sphincs_a_sha2_128s_simple_std_sign_signature_ctx(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *sk);
int pqmagic_sphincs_a_sha2_128s_simple_std_sign_verify_ctx(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *pk);
int pqmagic_sphincs_a_sha2_128s_simple_std_sign_ctx(unsigned char *sm, unsigned long long *smlen,
        const unsigned char *m, unsigned long long mlen,
        const unsigned char *context, size_t context_len, const unsigned char *sk);
int pqmagic_sphincs_a_sha2_128s_simple_std_sign_open_ctx(unsigned char *m, unsigned long long *mlen,
        const unsigned char *sm, unsigned long long smlen,
        const unsigned char *context, size_t context_len, const unsigned char *pk);
/* Raw internal input, without context encoding. optrand is half the public-key size;
 * NULL selects the deterministic PK.seed randomizer. Intended for KATs and
 * callers implementing their own explicit message encoding. */
int pqmagic_sphincs_a_sha2_128s_simple_std_sign_signature_internal(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *optrand);
int pqmagic_sphincs_a_sha2_128s_simple_std_sign_verify_internal(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *pk);


#define SPHINCS_A_SHA2_192f_PUBLICKEYBYTES   48
#define SPHINCS_A_SHA2_192f_SECRETKEYBYTES   96
#define SPHINCS_A_SHA2_192f_SIGBYTES         34896

// return 0 if success, or return error code (neg number).
int pqmagic_sphincs_a_sha2_192f_simple_std_sign_keypair(unsigned char *pk, unsigned char *sk);

// return 0 if success, or return error code (neg number).
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_sphincs_a_sha2_192f_simple_std_sign_signature(unsigned char *sm, size_t *smlen,
                                                          const unsigned char *m, size_t mlen,
                                                          const unsigned char *sk);
// Return 0 for a valid signature, -1 for an invalid signature.
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_sphincs_a_sha2_192f_simple_std_sign_verify(const unsigned char *sm, size_t smlen,
                                                       const unsigned char *m, size_t mlen,
                                                       const unsigned char *pk);

// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_sphincs_a_sha2_192f_simple_std_sign(unsigned char *sm, unsigned long long *smlen,
                                                const unsigned char *m, unsigned long long mlen,
                                                const unsigned char *sk);
// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_sphincs_a_sha2_192f_simple_std_sign_open(unsigned char *m, unsigned long long *mlen,
                                                     const unsigned char *sm, unsigned long long smlen,
                                                     const unsigned char *pk);

/* Pure encoding: 0x00 || context length || context || message (context <= 255 bytes).
 * The functions without _ctx use an empty context. Return 0 on success, -1 on failure.
 * Alpha uses this as a PQMagic extension, not as part of its NIST submission.
 */
int pqmagic_sphincs_a_sha2_192f_simple_std_sign_signature_ctx(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *sk);
int pqmagic_sphincs_a_sha2_192f_simple_std_sign_verify_ctx(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *pk);
int pqmagic_sphincs_a_sha2_192f_simple_std_sign_ctx(unsigned char *sm, unsigned long long *smlen,
        const unsigned char *m, unsigned long long mlen,
        const unsigned char *context, size_t context_len, const unsigned char *sk);
int pqmagic_sphincs_a_sha2_192f_simple_std_sign_open_ctx(unsigned char *m, unsigned long long *mlen,
        const unsigned char *sm, unsigned long long smlen,
        const unsigned char *context, size_t context_len, const unsigned char *pk);
/* Raw internal input, without context encoding. optrand is half the public-key size;
 * NULL selects the deterministic PK.seed randomizer. Intended for KATs and
 * callers implementing their own explicit message encoding. */
int pqmagic_sphincs_a_sha2_192f_simple_std_sign_signature_internal(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *optrand);
int pqmagic_sphincs_a_sha2_192f_simple_std_sign_verify_internal(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *pk);


#define SPHINCS_A_SHA2_192s_PUBLICKEYBYTES   48
#define SPHINCS_A_SHA2_192s_SECRETKEYBYTES   96
#define SPHINCS_A_SHA2_192s_SIGBYTES         14568

// return 0 if success, or return error code (neg number).
int pqmagic_sphincs_a_sha2_192s_simple_std_sign_keypair(unsigned char *pk, unsigned char *sk);

// return 0 if success, or return error code (neg number).
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_sphincs_a_sha2_192s_simple_std_sign_signature(unsigned char *sm, size_t *smlen,
                                                          const unsigned char *m, size_t mlen,
                                                          const unsigned char *sk);
// Return 0 for a valid signature, -1 for an invalid signature.
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_sphincs_a_sha2_192s_simple_std_sign_verify(const unsigned char *sm, size_t smlen,
                                                       const unsigned char *m, size_t mlen,
                                                       const unsigned char *pk);

// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_sphincs_a_sha2_192s_simple_std_sign(unsigned char *sm, unsigned long long *smlen,
                                                const unsigned char *m, unsigned long long mlen,
                                                const unsigned char *sk);
// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_sphincs_a_sha2_192s_simple_std_sign_open(unsigned char *m, unsigned long long *mlen,
                                                     const unsigned char *sm, unsigned long long smlen,
                                                     const unsigned char *pk);

/* Pure encoding: 0x00 || context length || context || message (context <= 255 bytes).
 * The functions without _ctx use an empty context. Return 0 on success, -1 on failure.
 * Alpha uses this as a PQMagic extension, not as part of its NIST submission.
 */
int pqmagic_sphincs_a_sha2_192s_simple_std_sign_signature_ctx(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *sk);
int pqmagic_sphincs_a_sha2_192s_simple_std_sign_verify_ctx(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *pk);
int pqmagic_sphincs_a_sha2_192s_simple_std_sign_ctx(unsigned char *sm, unsigned long long *smlen,
        const unsigned char *m, unsigned long long mlen,
        const unsigned char *context, size_t context_len, const unsigned char *sk);
int pqmagic_sphincs_a_sha2_192s_simple_std_sign_open_ctx(unsigned char *m, unsigned long long *mlen,
        const unsigned char *sm, unsigned long long smlen,
        const unsigned char *context, size_t context_len, const unsigned char *pk);
/* Raw internal input, without context encoding. optrand is half the public-key size;
 * NULL selects the deterministic PK.seed randomizer. Intended for KATs and
 * callers implementing their own explicit message encoding. */
int pqmagic_sphincs_a_sha2_192s_simple_std_sign_signature_internal(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *optrand);
int pqmagic_sphincs_a_sha2_192s_simple_std_sign_verify_internal(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *pk);


#define SPHINCS_A_SHA2_256f_PUBLICKEYBYTES   64
#define SPHINCS_A_SHA2_256f_SECRETKEYBYTES   128
#define SPHINCS_A_SHA2_256f_SIGBYTES         49312

// return 0 if success, or return error code (neg number).
int pqmagic_sphincs_a_sha2_256f_simple_std_sign_keypair(unsigned char *pk, unsigned char *sk);

// return 0 if success, or return error code (neg number).
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_sphincs_a_sha2_256f_simple_std_sign_signature(unsigned char *sm, size_t *smlen,
                                                          const unsigned char *m, size_t mlen,
                                                          const unsigned char *sk);
// Return 0 for a valid signature, -1 for an invalid signature.
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_sphincs_a_sha2_256f_simple_std_sign_verify(const unsigned char *sm, size_t smlen,
                                                       const unsigned char *m, size_t mlen,
                                                       const unsigned char *pk);

// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_sphincs_a_sha2_256f_simple_std_sign(unsigned char *sm, unsigned long long *smlen,
                                                const unsigned char *m, unsigned long long mlen,
                                                const unsigned char *sk);
// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_sphincs_a_sha2_256f_simple_std_sign_open(unsigned char *m, unsigned long long *mlen,
                                                     const unsigned char *sm, unsigned long long smlen,
                                                     const unsigned char *pk);

/* Pure encoding: 0x00 || context length || context || message (context <= 255 bytes).
 * The functions without _ctx use an empty context. Return 0 on success, -1 on failure.
 * Alpha uses this as a PQMagic extension, not as part of its NIST submission.
 */
int pqmagic_sphincs_a_sha2_256f_simple_std_sign_signature_ctx(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *sk);
int pqmagic_sphincs_a_sha2_256f_simple_std_sign_verify_ctx(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *pk);
int pqmagic_sphincs_a_sha2_256f_simple_std_sign_ctx(unsigned char *sm, unsigned long long *smlen,
        const unsigned char *m, unsigned long long mlen,
        const unsigned char *context, size_t context_len, const unsigned char *sk);
int pqmagic_sphincs_a_sha2_256f_simple_std_sign_open_ctx(unsigned char *m, unsigned long long *mlen,
        const unsigned char *sm, unsigned long long smlen,
        const unsigned char *context, size_t context_len, const unsigned char *pk);
/* Raw internal input, without context encoding. optrand is half the public-key size;
 * NULL selects the deterministic PK.seed randomizer. Intended for KATs and
 * callers implementing their own explicit message encoding. */
int pqmagic_sphincs_a_sha2_256f_simple_std_sign_signature_internal(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *optrand);
int pqmagic_sphincs_a_sha2_256f_simple_std_sign_verify_internal(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *pk);


#define SPHINCS_A_SHA2_256s_PUBLICKEYBYTES   64
#define SPHINCS_A_SHA2_256s_SECRETKEYBYTES   128
#define SPHINCS_A_SHA2_256s_SIGBYTES         27232

// return 0 if success, or return error code (neg number).
int pqmagic_sphincs_a_sha2_256s_simple_std_sign_keypair(unsigned char *pk, unsigned char *sk);

// return 0 if success, or return error code (neg number).
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_sphincs_a_sha2_256s_simple_std_sign_signature(unsigned char *sm, size_t *smlen,
                                                          const unsigned char *m, size_t mlen,
                                                          const unsigned char *sk);
// Return 0 for a valid signature, -1 for an invalid signature.
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_sphincs_a_sha2_256s_simple_std_sign_verify(const unsigned char *sm, size_t smlen,
                                                       const unsigned char *m, size_t mlen,
                                                       const unsigned char *pk);

// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_sphincs_a_sha2_256s_simple_std_sign(unsigned char *sm, unsigned long long *smlen,
                                                const unsigned char *m, unsigned long long mlen,
                                                const unsigned char *sk);
// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_sphincs_a_sha2_256s_simple_std_sign_open(unsigned char *m, unsigned long long *mlen,
                                                     const unsigned char *sm, unsigned long long smlen,
                                                     const unsigned char *pk);

/* Pure encoding: 0x00 || context length || context || message (context <= 255 bytes).
 * The functions without _ctx use an empty context. Return 0 on success, -1 on failure.
 * Alpha uses this as a PQMagic extension, not as part of its NIST submission.
 */
int pqmagic_sphincs_a_sha2_256s_simple_std_sign_signature_ctx(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *sk);
int pqmagic_sphincs_a_sha2_256s_simple_std_sign_verify_ctx(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *pk);
int pqmagic_sphincs_a_sha2_256s_simple_std_sign_ctx(unsigned char *sm, unsigned long long *smlen,
        const unsigned char *m, unsigned long long mlen,
        const unsigned char *context, size_t context_len, const unsigned char *sk);
int pqmagic_sphincs_a_sha2_256s_simple_std_sign_open_ctx(unsigned char *m, unsigned long long *mlen,
        const unsigned char *sm, unsigned long long smlen,
        const unsigned char *context, size_t context_len, const unsigned char *pk);
/* Raw internal input, without context encoding. optrand is half the public-key size;
 * NULL selects the deterministic PK.seed randomizer. Intended for KATs and
 * callers implementing their own explicit message encoding. */
int pqmagic_sphincs_a_sha2_256s_simple_std_sign_signature_internal(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *optrand);
int pqmagic_sphincs_a_sha2_256s_simple_std_sign_verify_internal(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *pk);


// ******************* SHA2 ****************** //


// ******************* SHAKE ****************** //

#define SPHINCS_A_SHAKE_128f_PUBLICKEYBYTES   32
#define SPHINCS_A_SHAKE_128f_SECRETKEYBYTES   64
#define SPHINCS_A_SHAKE_128f_SIGBYTES         16720

// return 0 if success, or return error code (neg number).
int pqmagic_sphincs_a_shake_128f_simple_std_sign_keypair(unsigned char *pk, unsigned char *sk);

// return 0 if success, or return error code (neg number).
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_sphincs_a_shake_128f_simple_std_sign_signature(unsigned char *sm, size_t *smlen,
                                                           const unsigned char *m, size_t mlen,
                                                           const unsigned char *sk);
// Return 0 for a valid signature, -1 for an invalid signature.
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_sphincs_a_shake_128f_simple_std_sign_verify(const unsigned char *sm, size_t smlen,
                                                        const unsigned char *m, size_t mlen,
                                                        const unsigned char *pk);

// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_sphincs_a_shake_128f_simple_std_sign(unsigned char *sm, unsigned long long *smlen,
                                                 const unsigned char *m, unsigned long long mlen,
                                                 const unsigned char *sk);
// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_sphincs_a_shake_128f_simple_std_sign_open(unsigned char *m, unsigned long long *mlen,
                                                      const unsigned char *sm, unsigned long long smlen,
                                                      const unsigned char *pk);

/* Pure encoding: 0x00 || context length || context || message (context <= 255 bytes).
 * The functions without _ctx use an empty context. Return 0 on success, -1 on failure.
 * Alpha uses this as a PQMagic extension, not as part of its NIST submission.
 */
int pqmagic_sphincs_a_shake_128f_simple_std_sign_signature_ctx(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *sk);
int pqmagic_sphincs_a_shake_128f_simple_std_sign_verify_ctx(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *pk);
int pqmagic_sphincs_a_shake_128f_simple_std_sign_ctx(unsigned char *sm, unsigned long long *smlen,
        const unsigned char *m, unsigned long long mlen,
        const unsigned char *context, size_t context_len, const unsigned char *sk);
int pqmagic_sphincs_a_shake_128f_simple_std_sign_open_ctx(unsigned char *m, unsigned long long *mlen,
        const unsigned char *sm, unsigned long long smlen,
        const unsigned char *context, size_t context_len, const unsigned char *pk);
/* Raw internal input, without context encoding. optrand is half the public-key size;
 * NULL selects the deterministic PK.seed randomizer. Intended for KATs and
 * callers implementing their own explicit message encoding. */
int pqmagic_sphincs_a_shake_128f_simple_std_sign_signature_internal(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *optrand);
int pqmagic_sphincs_a_shake_128f_simple_std_sign_verify_internal(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *pk);


#define SPHINCS_A_SHAKE_128s_PUBLICKEYBYTES   32
#define SPHINCS_A_SHAKE_128s_SECRETKEYBYTES   64
#define SPHINCS_A_SHAKE_128s_SIGBYTES         6880

// return 0 if success, or return error code (neg number).
int pqmagic_sphincs_a_shake_128s_simple_std_sign_keypair(unsigned char *pk, unsigned char *sk);

// return 0 if success, or return error code (neg number).
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_sphincs_a_shake_128s_simple_std_sign_signature(unsigned char *sm, size_t *smlen,
                                                           const unsigned char *m, size_t mlen,
                                                           const unsigned char *sk);
// Return 0 for a valid signature, -1 for an invalid signature.
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_sphincs_a_shake_128s_simple_std_sign_verify(const unsigned char *sm, size_t smlen,
                                                        const unsigned char *m, size_t mlen,
                                                        const unsigned char *pk);

// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_sphincs_a_shake_128s_simple_std_sign(unsigned char *sm, unsigned long long *smlen,
                                                 const unsigned char *m, unsigned long long mlen,
                                                 const unsigned char *sk);
// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_sphincs_a_shake_128s_simple_std_sign_open(unsigned char *m, unsigned long long *mlen,
                                                      const unsigned char *sm, unsigned long long smlen,
                                                      const unsigned char *pk);

/* Pure encoding: 0x00 || context length || context || message (context <= 255 bytes).
 * The functions without _ctx use an empty context. Return 0 on success, -1 on failure.
 * Alpha uses this as a PQMagic extension, not as part of its NIST submission.
 */
int pqmagic_sphincs_a_shake_128s_simple_std_sign_signature_ctx(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *sk);
int pqmagic_sphincs_a_shake_128s_simple_std_sign_verify_ctx(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *pk);
int pqmagic_sphincs_a_shake_128s_simple_std_sign_ctx(unsigned char *sm, unsigned long long *smlen,
        const unsigned char *m, unsigned long long mlen,
        const unsigned char *context, size_t context_len, const unsigned char *sk);
int pqmagic_sphincs_a_shake_128s_simple_std_sign_open_ctx(unsigned char *m, unsigned long long *mlen,
        const unsigned char *sm, unsigned long long smlen,
        const unsigned char *context, size_t context_len, const unsigned char *pk);
/* Raw internal input, without context encoding. optrand is half the public-key size;
 * NULL selects the deterministic PK.seed randomizer. Intended for KATs and
 * callers implementing their own explicit message encoding. */
int pqmagic_sphincs_a_shake_128s_simple_std_sign_signature_internal(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *optrand);
int pqmagic_sphincs_a_shake_128s_simple_std_sign_verify_internal(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *pk);


#define SPHINCS_A_SHAKE_192f_PUBLICKEYBYTES   48
#define SPHINCS_A_SHAKE_192f_SECRETKEYBYTES   96
#define SPHINCS_A_SHAKE_192f_SIGBYTES         34896

// return 0 if success, or return error code (neg number).
int pqmagic_sphincs_a_shake_192f_simple_std_sign_keypair(unsigned char *pk, unsigned char *sk);

// return 0 if success, or return error code (neg number).
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_sphincs_a_shake_192f_simple_std_sign_signature(unsigned char *sm, size_t *smlen,
                                                           const unsigned char *m, size_t mlen,
                                                           const unsigned char *sk);
// Return 0 for a valid signature, -1 for an invalid signature.
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_sphincs_a_shake_192f_simple_std_sign_verify(const unsigned char *sm, size_t smlen,
                                                        const unsigned char *m, size_t mlen,
                                                        const unsigned char *pk);

// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_sphincs_a_shake_192f_simple_std_sign(unsigned char *sm, unsigned long long *smlen,
                                                 const unsigned char *m, unsigned long long mlen,
                                                 const unsigned char *sk);
// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_sphincs_a_shake_192f_simple_std_sign_open(unsigned char *m, unsigned long long *mlen,
                                                      const unsigned char *sm, unsigned long long smlen,
                                                      const unsigned char *pk);

/* Pure encoding: 0x00 || context length || context || message (context <= 255 bytes).
 * The functions without _ctx use an empty context. Return 0 on success, -1 on failure.
 * Alpha uses this as a PQMagic extension, not as part of its NIST submission.
 */
int pqmagic_sphincs_a_shake_192f_simple_std_sign_signature_ctx(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *sk);
int pqmagic_sphincs_a_shake_192f_simple_std_sign_verify_ctx(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *pk);
int pqmagic_sphincs_a_shake_192f_simple_std_sign_ctx(unsigned char *sm, unsigned long long *smlen,
        const unsigned char *m, unsigned long long mlen,
        const unsigned char *context, size_t context_len, const unsigned char *sk);
int pqmagic_sphincs_a_shake_192f_simple_std_sign_open_ctx(unsigned char *m, unsigned long long *mlen,
        const unsigned char *sm, unsigned long long smlen,
        const unsigned char *context, size_t context_len, const unsigned char *pk);
/* Raw internal input, without context encoding. optrand is half the public-key size;
 * NULL selects the deterministic PK.seed randomizer. Intended for KATs and
 * callers implementing their own explicit message encoding. */
int pqmagic_sphincs_a_shake_192f_simple_std_sign_signature_internal(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *optrand);
int pqmagic_sphincs_a_shake_192f_simple_std_sign_verify_internal(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *pk);


#define SPHINCS_A_SHAKE_192s_PUBLICKEYBYTES   48
#define SPHINCS_A_SHAKE_192s_SECRETKEYBYTES   96
#define SPHINCS_A_SHAKE_192s_SIGBYTES         14568

// return 0 if success, or return error code (neg number).
int pqmagic_sphincs_a_shake_192s_simple_std_sign_keypair(unsigned char *pk, unsigned char *sk);

// return 0 if success, or return error code (neg number).
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_sphincs_a_shake_192s_simple_std_sign_signature(unsigned char *sm, size_t *smlen,
                                                           const unsigned char *m, size_t mlen,
                                                           const unsigned char *sk);
// Return 0 for a valid signature, -1 for an invalid signature.
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_sphincs_a_shake_192s_simple_std_sign_verify(const unsigned char *sm, size_t smlen,
                                                        const unsigned char *m, size_t mlen,
                                                        const unsigned char *pk);

// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_sphincs_a_shake_192s_simple_std_sign(unsigned char *sm, unsigned long long *smlen,
                                                 const unsigned char *m, unsigned long long mlen,
                                                 const unsigned char *sk);
// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_sphincs_a_shake_192s_simple_std_sign_open(unsigned char *m, unsigned long long *mlen,
                                                      const unsigned char *sm, unsigned long long smlen,
                                                      const unsigned char *pk);

/* Pure encoding: 0x00 || context length || context || message (context <= 255 bytes).
 * The functions without _ctx use an empty context. Return 0 on success, -1 on failure.
 * Alpha uses this as a PQMagic extension, not as part of its NIST submission.
 */
int pqmagic_sphincs_a_shake_192s_simple_std_sign_signature_ctx(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *sk);
int pqmagic_sphincs_a_shake_192s_simple_std_sign_verify_ctx(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *pk);
int pqmagic_sphincs_a_shake_192s_simple_std_sign_ctx(unsigned char *sm, unsigned long long *smlen,
        const unsigned char *m, unsigned long long mlen,
        const unsigned char *context, size_t context_len, const unsigned char *sk);
int pqmagic_sphincs_a_shake_192s_simple_std_sign_open_ctx(unsigned char *m, unsigned long long *mlen,
        const unsigned char *sm, unsigned long long smlen,
        const unsigned char *context, size_t context_len, const unsigned char *pk);
/* Raw internal input, without context encoding. optrand is half the public-key size;
 * NULL selects the deterministic PK.seed randomizer. Intended for KATs and
 * callers implementing their own explicit message encoding. */
int pqmagic_sphincs_a_shake_192s_simple_std_sign_signature_internal(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *optrand);
int pqmagic_sphincs_a_shake_192s_simple_std_sign_verify_internal(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *pk);


#define SPHINCS_A_SHAKE_256f_PUBLICKEYBYTES   64
#define SPHINCS_A_SHAKE_256f_SECRETKEYBYTES   128
#define SPHINCS_A_SHAKE_256f_SIGBYTES         49312

// return 0 if success, or return error code (neg number).
int pqmagic_sphincs_a_shake_256f_simple_std_sign_keypair(unsigned char *pk, unsigned char *sk);

// return 0 if success, or return error code (neg number).
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_sphincs_a_shake_256f_simple_std_sign_signature(unsigned char *sm, size_t *smlen,
                                                           const unsigned char *m, size_t mlen,
                                                           const unsigned char *sk);
// Return 0 for a valid signature, -1 for an invalid signature.
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_sphincs_a_shake_256f_simple_std_sign_verify(const unsigned char *sm, size_t smlen,
                                                        const unsigned char *m, size_t mlen,
                                                        const unsigned char *pk);

// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_sphincs_a_shake_256f_simple_std_sign(unsigned char *sm, unsigned long long *smlen,
                                                 const unsigned char *m, unsigned long long mlen,
                                                 const unsigned char *sk);
// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_sphincs_a_shake_256f_simple_std_sign_open(unsigned char *m, unsigned long long *mlen,
                                                      const unsigned char *sm, unsigned long long smlen,
                                                      const unsigned char *pk);

/* Pure encoding: 0x00 || context length || context || message (context <= 255 bytes).
 * The functions without _ctx use an empty context. Return 0 on success, -1 on failure.
 * Alpha uses this as a PQMagic extension, not as part of its NIST submission.
 */
int pqmagic_sphincs_a_shake_256f_simple_std_sign_signature_ctx(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *sk);
int pqmagic_sphincs_a_shake_256f_simple_std_sign_verify_ctx(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *pk);
int pqmagic_sphincs_a_shake_256f_simple_std_sign_ctx(unsigned char *sm, unsigned long long *smlen,
        const unsigned char *m, unsigned long long mlen,
        const unsigned char *context, size_t context_len, const unsigned char *sk);
int pqmagic_sphincs_a_shake_256f_simple_std_sign_open_ctx(unsigned char *m, unsigned long long *mlen,
        const unsigned char *sm, unsigned long long smlen,
        const unsigned char *context, size_t context_len, const unsigned char *pk);
/* Raw internal input, without context encoding. optrand is half the public-key size;
 * NULL selects the deterministic PK.seed randomizer. Intended for KATs and
 * callers implementing their own explicit message encoding. */
int pqmagic_sphincs_a_shake_256f_simple_std_sign_signature_internal(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *optrand);
int pqmagic_sphincs_a_shake_256f_simple_std_sign_verify_internal(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *pk);


#define SPHINCS_A_SHAKE_256s_PUBLICKEYBYTES   64
#define SPHINCS_A_SHAKE_256s_SECRETKEYBYTES   128
#define SPHINCS_A_SHAKE_256s_SIGBYTES         27232

// return 0 if success, or return error code (neg number).
int pqmagic_sphincs_a_shake_256s_simple_std_sign_keypair(unsigned char *pk, unsigned char *sk);

// return 0 if success, or return error code (neg number).
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_sphincs_a_shake_256s_simple_std_sign_signature(unsigned char *sm, size_t *smlen,
                                                           const unsigned char *m, size_t mlen,
                                                           const unsigned char *sk);
// Return 0 for a valid signature, -1 for an invalid signature.
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_sphincs_a_shake_256s_simple_std_sign_verify(const unsigned char *sm, size_t smlen,
                                                        const unsigned char *m, size_t mlen,
                                                        const unsigned char *pk);

// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_sphincs_a_shake_256s_simple_std_sign(unsigned char *sm, unsigned long long *smlen,
                                                 const unsigned char *m, unsigned long long mlen,
                                                 const unsigned char *sk);
// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_sphincs_a_shake_256s_simple_std_sign_open(unsigned char *m, unsigned long long *mlen,
                                                      const unsigned char *sm, unsigned long long smlen,
                                                      const unsigned char *pk);

/* Pure encoding: 0x00 || context length || context || message (context <= 255 bytes).
 * The functions without _ctx use an empty context. Return 0 on success, -1 on failure.
 * Alpha uses this as a PQMagic extension, not as part of its NIST submission.
 */
int pqmagic_sphincs_a_shake_256s_simple_std_sign_signature_ctx(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *sk);
int pqmagic_sphincs_a_shake_256s_simple_std_sign_verify_ctx(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *pk);
int pqmagic_sphincs_a_shake_256s_simple_std_sign_ctx(unsigned char *sm, unsigned long long *smlen,
        const unsigned char *m, unsigned long long mlen,
        const unsigned char *context, size_t context_len, const unsigned char *sk);
int pqmagic_sphincs_a_shake_256s_simple_std_sign_open_ctx(unsigned char *m, unsigned long long *mlen,
        const unsigned char *sm, unsigned long long smlen,
        const unsigned char *context, size_t context_len, const unsigned char *pk);
/* Raw internal input, without context encoding. optrand is half the public-key size;
 * NULL selects the deterministic PK.seed randomizer. Intended for KATs and
 * callers implementing their own explicit message encoding. */
int pqmagic_sphincs_a_shake_256s_simple_std_sign_signature_internal(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *optrand);
int pqmagic_sphincs_a_shake_256s_simple_std_sign_verify_internal(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *pk);


// ******************* SHAKE ****************** //

// ******************* SM3 ****************** //

#define SPHINCS_A_SM3_128f_PUBLICKEYBYTES   32
#define SPHINCS_A_SM3_128f_SECRETKEYBYTES   64
#define SPHINCS_A_SM3_128f_SIGBYTES         16720

// return 0 if success, or return error code (neg number).
int pqmagic_sphincs_a_sm3_128f_simple_std_sign_keypair(unsigned char *pk, unsigned char *sk);

// return 0 if success, or return error code (neg number).
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_sphincs_a_sm3_128f_simple_std_sign_signature(unsigned char *sm, size_t *smlen,
                                                         const unsigned char *m, size_t mlen,
                                                         const unsigned char *sk);
// Return 0 for a valid signature, -1 for an invalid signature.
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_sphincs_a_sm3_128f_simple_std_sign_verify(const unsigned char *sm, size_t smlen,
                                                      const unsigned char *m, size_t mlen,
                                                      const unsigned char *pk);

// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_sphincs_a_sm3_128f_simple_std_sign(unsigned char *sm, unsigned long long *smlen,
                                               const unsigned char *m, unsigned long long mlen,
                                               const unsigned char *sk);
// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_sphincs_a_sm3_128f_simple_std_sign_open(unsigned char *m, unsigned long long *mlen,
                                                    const unsigned char *sm, unsigned long long smlen,
                                                    const unsigned char *pk);

/* Pure encoding: 0x00 || context length || context || message (context <= 255 bytes).
 * The functions without _ctx use an empty context. Return 0 on success, -1 on failure.
 * Alpha uses this as a PQMagic extension, not as part of its NIST submission.
 */
int pqmagic_sphincs_a_sm3_128f_simple_std_sign_signature_ctx(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *sk);
int pqmagic_sphincs_a_sm3_128f_simple_std_sign_verify_ctx(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *pk);
int pqmagic_sphincs_a_sm3_128f_simple_std_sign_ctx(unsigned char *sm, unsigned long long *smlen,
        const unsigned char *m, unsigned long long mlen,
        const unsigned char *context, size_t context_len, const unsigned char *sk);
int pqmagic_sphincs_a_sm3_128f_simple_std_sign_open_ctx(unsigned char *m, unsigned long long *mlen,
        const unsigned char *sm, unsigned long long smlen,
        const unsigned char *context, size_t context_len, const unsigned char *pk);
/* Raw internal input, without context encoding. optrand is half the public-key size;
 * NULL selects the deterministic PK.seed randomizer. Intended for KATs and
 * callers implementing their own explicit message encoding. */
int pqmagic_sphincs_a_sm3_128f_simple_std_sign_signature_internal(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *optrand);
int pqmagic_sphincs_a_sm3_128f_simple_std_sign_verify_internal(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *pk);


#define SPHINCS_A_SM3_128s_PUBLICKEYBYTES   32
#define SPHINCS_A_SM3_128s_SECRETKEYBYTES   64
#define SPHINCS_A_SM3_128s_SIGBYTES         6880

// return 0 if success, or return error code (neg number).
int pqmagic_sphincs_a_sm3_128s_simple_std_sign_keypair(unsigned char *pk, unsigned char *sk);

// return 0 if success, or return error code (neg number).
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_sphincs_a_sm3_128s_simple_std_sign_signature(unsigned char *sm, size_t *smlen,
                                                         const unsigned char *m, size_t mlen,
                                                         const unsigned char *sk);
// Return 0 for a valid signature, -1 for an invalid signature.
// sm pointer to output signature (of length CRYPTO_BYTES)
int pqmagic_sphincs_a_sm3_128s_simple_std_sign_verify(const unsigned char *sm, size_t smlen,
                                                      const unsigned char *m, size_t mlen,
                                                      const unsigned char *pk);

// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_sphincs_a_sm3_128s_simple_std_sign(unsigned char *sm, unsigned long long *smlen,
                                               const unsigned char *m, unsigned long long mlen,
                                               const unsigned char *sk);
// sm pointer to output signed message
// (allocated array with signature (CRYPTO_BYTES) + message (mlen bytes))
int pqmagic_sphincs_a_sm3_128s_simple_std_sign_open(unsigned char *m, unsigned long long *mlen,
                                                    const unsigned char *sm, unsigned long long smlen,
                                                    const unsigned char *pk);

/* Pure encoding: 0x00 || context length || context || message (context <= 255 bytes).
 * The functions without _ctx use an empty context. Return 0 on success, -1 on failure.
 * Alpha uses this as a PQMagic extension, not as part of its NIST submission.
 */
int pqmagic_sphincs_a_sm3_128s_simple_std_sign_signature_ctx(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *sk);
int pqmagic_sphincs_a_sm3_128s_simple_std_sign_verify_ctx(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *context, size_t context_len,
        const uint8_t *pk);
int pqmagic_sphincs_a_sm3_128s_simple_std_sign_ctx(unsigned char *sm, unsigned long long *smlen,
        const unsigned char *m, unsigned long long mlen,
        const unsigned char *context, size_t context_len, const unsigned char *sk);
int pqmagic_sphincs_a_sm3_128s_simple_std_sign_open_ctx(unsigned char *m, unsigned long long *mlen,
        const unsigned char *sm, unsigned long long smlen,
        const unsigned char *context, size_t context_len, const unsigned char *pk);
/* Raw internal input, without context encoding. optrand is half the public-key size;
 * NULL selects the deterministic PK.seed randomizer. Intended for KATs and
 * callers implementing their own explicit message encoding. */
int pqmagic_sphincs_a_sm3_128s_simple_std_sign_signature_internal(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *optrand);
int pqmagic_sphincs_a_sm3_128s_simple_std_sign_verify_internal(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen, const uint8_t *pk);


// ******************* SM3 ****************** //

/*
    SPHINCS-Alpha API END
*/





///////////////////////////////////////////////////////////////////////////////

/*
    ML-KEM API START
*/

#define ML_KEM_512_PUBLICKEYBYTES     800
#define ML_KEM_512_SECRETKEYBYTES     1632
#define ML_KEM_512_CIPHERTEXTBYTES    768
#define ML_KEM_512_SSBYTES            32

int pqmagic_ml_kem_512_std_keypair(unsigned char *pk, unsigned char *sk);

/*
 * Internal Method
 */
int pqmagic_ml_kem_512_std_keypair_internal(
    unsigned char *pk, unsigned char *sk,
    unsigned char *keypair_coins);

int pqmagic_ml_kem_512_std_enc(
    unsigned char *ct,
    unsigned char *ss,
    const unsigned char *pk);

/*
 * Internal Method
 */
int pqmagic_ml_kem_512_std_enc_internal(
    unsigned char *ct, unsigned char *ss,
    const unsigned char *pk, unsigned char *kem_enc_coins);

int pqmagic_ml_kem_512_std_dec(
    unsigned char *ss,
    const unsigned char *ct,
    const unsigned char *sk);

#define ML_KEM_768_PUBLICKEYBYTES     1184
#define ML_KEM_768_SECRETKEYBYTES     2400
#define ML_KEM_768_CIPHERTEXTBYTES    1088
#define ML_KEM_768_SSBYTES            32

int pqmagic_ml_kem_768_std_keypair(unsigned char *pk, unsigned char *sk);

/*
 * Internal Method
 */
int pqmagic_ml_kem_768_std_keypair_internal(
    unsigned char *pk, unsigned char *sk,
    unsigned char *keypair_coins);

int pqmagic_ml_kem_768_std_enc(
    unsigned char *ct,
    unsigned char *ss,
    const unsigned char *pk);

/*
 * Internal Method
 */
int pqmagic_ml_kem_768_std_enc_internal(
    unsigned char *ct, unsigned char *ss,
    const unsigned char *pk, unsigned char *kem_enc_coins);

int pqmagic_ml_kem_768_std_dec(
    unsigned char *ss,
    const unsigned char *ct,
    const unsigned char *sk);

#define ML_KEM_1024_PUBLICKEYBYTES     1568
#define ML_KEM_1024_SECRETKEYBYTES     3168
#define ML_KEM_1024_CIPHERTEXTBYTES    1568
#define ML_KEM_1024_SSBYTES            32

int pqmagic_ml_kem_1024_std_keypair(unsigned char *pk, unsigned char *sk);

/*
 * Internal Method
 */
int pqmagic_ml_kem_1024_std_keypair_internal(
    unsigned char *pk, unsigned char *sk,
    unsigned char *keypair_coins);

int pqmagic_ml_kem_1024_std_enc(
    unsigned char *ct,
    unsigned char *ss,
    const unsigned char *pk);

/*
 * Internal Method
 */
int pqmagic_ml_kem_1024_std_enc_internal(
    unsigned char *ct, unsigned char *ss,
    const unsigned char *pk, unsigned char *kem_enc_coins);

int pqmagic_ml_kem_1024_std_dec(
    unsigned char *ss,
    const unsigned char *ct,
    const unsigned char *sk);

/*
    ML-KEM API END
*/


/*
    KYBER API START
*/

#define KYBER512_PUBLICKEYBYTES     800
#define KYBER512_SECRETKEYBYTES     1632
#define KYBER512_CIPHERTEXTBYTES    768
#define KYBER512_SSBYTES            32

int pqmagic_kyber512_std_keypair(unsigned char *pk, unsigned char *sk);

/*
 * Internal Method
 */
int pqmagic_kyber512_std_keypair_internal(
    unsigned char *pk, unsigned char *sk,
    unsigned char *keypair_coins);

int pqmagic_kyber512_std_enc(
    unsigned char *ct,
    unsigned char *ss,
    const unsigned char *pk);

/*
 * Internal Method
 */
int pqmagic_kyber512_std_enc_internal(
    unsigned char *ct, unsigned char *ss,
    const unsigned char *pk, unsigned char *kem_enc_coins);

int pqmagic_kyber512_std_dec(
    unsigned char *ss,
    const unsigned char *ct,
    const unsigned char *sk);

#define KYBER768_PUBLICKEYBYTES     1184
#define KYBER768_SECRETKEYBYTES     2400
#define KYBER768_CIPHERTEXTBYTES    1088
#define KYBER768_SSBYTES            32

int pqmagic_kyber768_std_keypair(unsigned char *pk, unsigned char *sk);

/*
 * Internal Method
 */
int pqmagic_kyber768_std_keypair_internal(
    unsigned char *pk, unsigned char *sk,
    unsigned char *keypair_coins);

int pqmagic_kyber768_std_enc(
    unsigned char *ct,
    unsigned char *ss,
    const unsigned char *pk);

/*
 * Internal Method
 */
int pqmagic_kyber768_std_enc_internal(
    unsigned char *ct, unsigned char *ss,
    const unsigned char *pk, unsigned char *kem_enc_coins);

int pqmagic_kyber768_std_dec(
    unsigned char *ss,
    const unsigned char *ct,
    const unsigned char *sk);

#define KYBER1024_PUBLICKEYBYTES     1568
#define KYBER1024_SECRETKEYBYTES     3168
#define KYBER1024_CIPHERTEXTBYTES    1568
#define KYBER1024_SSBYTES            32

int pqmagic_kyber1024_std_keypair(unsigned char *pk, unsigned char *sk);

/*
 * Internal Method
 */
int pqmagic_kyber1024_std_keypair_internal(
    unsigned char *pk, unsigned char *sk,
    unsigned char *keypair_coins);

int pqmagic_kyber1024_std_enc(
    unsigned char *ct,
    unsigned char *ss,
    const unsigned char *pk);

/*
 * Internal Method
 */
int pqmagic_kyber1024_std_enc_internal(
    unsigned char *ct, unsigned char *ss,
    const unsigned char *pk, unsigned char *kem_enc_coins);

int pqmagic_kyber1024_std_dec(
    unsigned char *ss,
    const unsigned char *ct,
    const unsigned char *sk);

/*
    KYBER API END
*/

/*
    AIGIS-ENC API START
*/

#define AIGIS_ENC_1_PUBLICKEYBYTES     672
#define AIGIS_ENC_1_SECRETKEYBYTES     1568
#define AIGIS_ENC_1_CIPHERTEXTBYTES    736
#define AIGIS_ENC_1_SSBYTES            32

int pqmagic_aigis_enc_1_std_keypair(unsigned char *pk, unsigned char *sk);

/*
 * Internal Method
 */
int pqmagic_aigis_enc_1_std_keypair_internal(
    unsigned char *pk, unsigned char *sk,
    unsigned char *keypair_coins);

int pqmagic_aigis_enc_1_std_enc(
    unsigned char *ct,
    unsigned char *ss,
    const unsigned char *pk);

/*
 * Internal Method
 */
int pqmagic_aigis_enc_1_std_enc_internal(
    unsigned char *ct, unsigned char *ss,
    const unsigned char *pk, unsigned char *kem_enc_coins);

int pqmagic_aigis_enc_1_std_dec(
    unsigned char *ss,
    const unsigned char *ct,
    const unsigned char *sk);

#define AIGIS_ENC_2_PUBLICKEYBYTES     896
#define AIGIS_ENC_2_SECRETKEYBYTES     2208
#define AIGIS_ENC_2_CIPHERTEXTBYTES    992
#define AIGIS_ENC_2_SSBYTES            32

int pqmagic_aigis_enc_2_std_keypair(unsigned char *pk, unsigned char *sk);

/*
 * Internal Method
 */
int pqmagic_aigis_enc_2_std_keypair_internal(
    unsigned char *pk, unsigned char *sk,
    unsigned char *keypair_coins);

int pqmagic_aigis_enc_2_std_enc(
    unsigned char *ct,
    unsigned char *ss,
    const unsigned char *pk);

/*
 * Internal Method
 */
int pqmagic_aigis_enc_2_std_enc_internal(
    unsigned char *ct, unsigned char *ss,
    const unsigned char *pk, unsigned char *kem_enc_coins);

int pqmagic_aigis_enc_2_std_dec(
    unsigned char *ss,
    const unsigned char *ct,
    const unsigned char *sk);

#define AIGIS_ENC_3_PUBLICKEYBYTES     992
#define AIGIS_ENC_3_SECRETKEYBYTES     2304
#define AIGIS_ENC_3_CIPHERTEXTBYTES    1056
#define AIGIS_ENC_3_SSBYTES            32

int pqmagic_aigis_enc_3_std_keypair(unsigned char *pk, unsigned char *sk);

/*
 * Internal Method
 */
int pqmagic_aigis_enc_3_std_keypair_internal(
    unsigned char *pk, unsigned char *sk,
    unsigned char *keypair_coins);

int pqmagic_aigis_enc_3_std_enc(
    unsigned char *ct,
    unsigned char *ss,
    const unsigned char *pk);

/*
 * Internal Method
 */
int pqmagic_aigis_enc_3_std_enc_internal(
    unsigned char *ct, unsigned char *ss,
    const unsigned char *pk, unsigned char *kem_enc_coins);

int pqmagic_aigis_enc_3_std_dec(
    unsigned char *ss,
    const unsigned char *ct,
    const unsigned char *sk);

#define AIGIS_ENC_4_PUBLICKEYBYTES     1440
#define AIGIS_ENC_4_SECRETKEYBYTES     3168
#define AIGIS_ENC_4_CIPHERTEXTBYTES    1568
#define AIGIS_ENC_4_SSBYTES            32

int pqmagic_aigis_enc_4_std_keypair(unsigned char *pk, unsigned char *sk);

/*
 * Internal Method
 */
int pqmagic_aigis_enc_4_std_keypair_internal(
    unsigned char *pk, unsigned char *sk,
    unsigned char *keypair_coins);

int pqmagic_aigis_enc_4_std_enc(
    unsigned char *ct,
    unsigned char *ss,
    const unsigned char *pk);

/*
 * Internal Method
 */
int pqmagic_aigis_enc_4_std_enc_internal(
    unsigned char *ct, unsigned char *ss,
    const unsigned char *pk, unsigned char *kem_enc_coins);

int pqmagic_aigis_enc_4_std_dec(
    unsigned char *ss,
    const unsigned char *ct,
    const unsigned char *sk);

/*
    AIGIS-ENC API END
*/


/* Additional algorithm APIs */
#endif

#define PQMAGIC_AIGIS_ENC_PLUS_1_PUBLICKEYBYTES 656
#define PQMAGIC_AIGIS_ENC_PLUS_1_SECRETKEYBYTES 1456
#define PQMAGIC_AIGIS_ENC_PLUS_1_CIPHERTEXTBYTES 896
#define PQMAGIC_AIGIS_ENC_PLUS_1_BYTES 16
int pqmagic_aigis_enc_plus_1_std_mkem_keygen(uint8_t *pk, uint8_t *sk);
int pqmagic_aigis_enc_plus_1_std_mkem_enc(uint8_t *pk, uint8_t *ss, uint8_t *ct);
int pqmagic_aigis_enc_plus_1_std_mdkem_enc(uint8_t *pk, uint8_t *rnd, uint8_t *ss, uint8_t *ct);
int pqmagic_aigis_enc_plus_1_std_mkem_dec(uint8_t *sk, uint8_t *ct, uint8_t *ss);

#define PQMAGIC_AIGIS_ENC_PLUS_2_PUBLICKEYBYTES 1312
#define PQMAGIC_AIGIS_ENC_PLUS_2_SECRETKEYBYTES 2912
#define PQMAGIC_AIGIS_ENC_PLUS_2_CIPHERTEXTBYTES 1664
#define PQMAGIC_AIGIS_ENC_PLUS_2_BYTES 32
int pqmagic_aigis_enc_plus_2_std_mkem_keygen(uint8_t *pk, uint8_t *sk);
int pqmagic_aigis_enc_plus_2_std_mkem_enc(uint8_t *pk, uint8_t *ss, uint8_t *ct);
int pqmagic_aigis_enc_plus_2_std_mdkem_enc(uint8_t *pk, uint8_t *rnd, uint8_t *ss, uint8_t *ct);
int pqmagic_aigis_enc_plus_2_std_mkem_dec(uint8_t *sk, uint8_t *ct, uint8_t *ss);

#define PQMAGIC_AIGIS_ENC_PLUS_3_PUBLICKEYBYTES 2624
#define PQMAGIC_AIGIS_ENC_PLUS_3_SECRETKEYBYTES 5824
#define PQMAGIC_AIGIS_ENC_PLUS_3_CIPHERTEXTBYTES 3584
#define PQMAGIC_AIGIS_ENC_PLUS_3_BYTES 64
int pqmagic_aigis_enc_plus_3_std_mkem_keygen(uint8_t *pk, uint8_t *sk);
int pqmagic_aigis_enc_plus_3_std_mkem_enc(uint8_t *pk, uint8_t *ss, uint8_t *ct);
int pqmagic_aigis_enc_plus_3_std_mdkem_enc(uint8_t *pk, uint8_t *rnd, uint8_t *ss, uint8_t *ct);
int pqmagic_aigis_enc_plus_3_std_mkem_dec(uint8_t *sk, uint8_t *ct, uint8_t *ss);

#define PQMAGIC_NEV_512_769_C_PUBLICKEYBYTES 615
#define PQMAGIC_NEV_512_769_C_SECRETKEYBYTES 1246
#define PQMAGIC_NEV_512_769_C_CIPHERTEXTBYTES 512
#define PQMAGIC_NEV_512_769_C_BYTES 16
int pqmagic_nev_512_769_c_std_kem_cca_keygen(uint8_t *pk, uint8_t *sk);
int pqmagic_nev_512_769_c_std_kem_cca_enc(uint8_t *ss, uint8_t *ct, const uint8_t *pk);
int pqmagic_nev_512_769_c_std_kem_cca_dec(uint8_t *ss, uint8_t *ct, uint8_t *sk);

#define PQMAGIC_NEV_1024_769_C_PUBLICKEYBYTES 1229
#define PQMAGIC_NEV_1024_769_C_SECRETKEYBYTES 2490
#define PQMAGIC_NEV_1024_769_C_CIPHERTEXTBYTES 1024
#define PQMAGIC_NEV_1024_769_C_BYTES 32
int pqmagic_nev_1024_769_c_std_kem_cca_keygen(uint8_t *pk, uint8_t *sk);
int pqmagic_nev_1024_769_c_std_kem_cca_enc(uint8_t *ss, uint8_t *ct, const uint8_t *pk);
int pqmagic_nev_1024_769_c_std_kem_cca_dec(uint8_t *ss, uint8_t *ct, uint8_t *sk);

#define PQMAGIC_NEV_2048_769_C_PUBLICKEYBYTES 2458
#define PQMAGIC_NEV_2048_769_C_SECRETKEYBYTES 4980
#define PQMAGIC_NEV_2048_769_C_CIPHERTEXTBYTES 2048
#define PQMAGIC_NEV_2048_769_C_BYTES 64
int pqmagic_nev_2048_769_c_std_kem_cca_keygen(uint8_t *pk, uint8_t *sk);
int pqmagic_nev_2048_769_c_std_kem_cca_enc(uint8_t *ss, uint8_t *ct, const uint8_t *pk);
int pqmagic_nev_2048_769_c_std_kem_cca_dec(uint8_t *ss, uint8_t *ct, uint8_t *sk);

#define PQMAGIC_NEV_512_1409_PUBLICKEYBYTES 672
#define PQMAGIC_NEV_512_1409_SECRETKEYBYTES 1360
#define PQMAGIC_NEV_512_1409_CIPHERTEXTBYTES 672
#define PQMAGIC_NEV_512_1409_BYTES 16
int pqmagic_nev_512_1409_std_kem_cca_keygen(uint8_t *pk, uint8_t *sk);
int pqmagic_nev_512_1409_std_kem_cca_enc(uint8_t *ss, uint8_t *ct, const uint8_t *pk);
int pqmagic_nev_512_1409_std_kem_cca_dec(uint8_t *ss, uint8_t *ct, uint8_t *sk);

#define PQMAGIC_NEV_1024_1409_PUBLICKEYBYTES 1344
#define PQMAGIC_NEV_1024_1409_SECRETKEYBYTES 2720
#define PQMAGIC_NEV_1024_1409_CIPHERTEXTBYTES 1344
#define PQMAGIC_NEV_1024_1409_BYTES 32
int pqmagic_nev_1024_1409_std_kem_cca_keygen(uint8_t *pk, uint8_t *sk);
int pqmagic_nev_1024_1409_std_kem_cca_enc(uint8_t *ss, uint8_t *ct, const uint8_t *pk);
int pqmagic_nev_1024_1409_std_kem_cca_dec(uint8_t *ss, uint8_t *ct, uint8_t *sk);

#define PQMAGIC_NEV_2048_1409_PUBLICKEYBYTES 2688
#define PQMAGIC_NEV_2048_1409_SECRETKEYBYTES 5440
#define PQMAGIC_NEV_2048_1409_CIPHERTEXTBYTES 2688
#define PQMAGIC_NEV_2048_1409_BYTES 64
int pqmagic_nev_2048_1409_std_kem_cca_keygen(uint8_t *pk, uint8_t *sk);
int pqmagic_nev_2048_1409_std_kem_cca_enc(uint8_t *ss, uint8_t *ct, const uint8_t *pk);
int pqmagic_nev_2048_1409_std_kem_cca_dec(uint8_t *ss, uint8_t *ct, uint8_t *sk);

#define PQMAGIC_NEV_512_3329_PUBLICKEYBYTES 768
#define PQMAGIC_NEV_512_3329_SECRETKEYBYTES 1552
#define PQMAGIC_NEV_512_3329_CIPHERTEXTBYTES 768
#define PQMAGIC_NEV_512_3329_BYTES 16
int pqmagic_nev_512_3329_std_kem_cca_keygen(uint8_t *pk, uint8_t *sk);
int pqmagic_nev_512_3329_std_kem_cca_enc(uint8_t *ss, uint8_t *ct, const uint8_t *pk);
int pqmagic_nev_512_3329_std_kem_cca_dec(uint8_t *ss, uint8_t *ct, uint8_t *sk);

#define PQMAGIC_NEV_1024_3329_PUBLICKEYBYTES 1536
#define PQMAGIC_NEV_1024_3329_SECRETKEYBYTES 3104
#define PQMAGIC_NEV_1024_3329_CIPHERTEXTBYTES 1536
#define PQMAGIC_NEV_1024_3329_BYTES 32
int pqmagic_nev_1024_3329_std_kem_cca_keygen(uint8_t *pk, uint8_t *sk);
int pqmagic_nev_1024_3329_std_kem_cca_enc(uint8_t *ss, uint8_t *ct, const uint8_t *pk);
int pqmagic_nev_1024_3329_std_kem_cca_dec(uint8_t *ss, uint8_t *ct, uint8_t *sk);

#define PQMAGIC_NEV_2048_3329_PUBLICKEYBYTES 3072
#define PQMAGIC_NEV_2048_3329_SECRETKEYBYTES 6208
#define PQMAGIC_NEV_2048_3329_CIPHERTEXTBYTES 3072
#define PQMAGIC_NEV_2048_3329_BYTES 64
int pqmagic_nev_2048_3329_std_kem_cca_keygen(uint8_t *pk, uint8_t *sk);
int pqmagic_nev_2048_3329_std_kem_cca_enc(uint8_t *ss, uint8_t *ct, const uint8_t *pk);
int pqmagic_nev_2048_3329_std_kem_cca_dec(uint8_t *ss, uint8_t *ct, uint8_t *sk);

#define PQMAGIC_NEV_512_769_PUBLICKEYBYTES 615
#define PQMAGIC_NEV_512_769_SECRETKEYBYTES 1246
#define PQMAGIC_NEV_512_769_CIPHERTEXTBYTES 615
#define PQMAGIC_NEV_512_769_BYTES 16
int pqmagic_nev_512_769_std_kem_cca_keygen(uint8_t *pk, uint8_t *sk);
int pqmagic_nev_512_769_std_kem_cca_enc(uint8_t *ss, uint8_t *ct, const uint8_t *pk);
int pqmagic_nev_512_769_std_kem_cca_dec(uint8_t *ss, uint8_t *ct, uint8_t *sk);

#define PQMAGIC_NEV_1024_769_PUBLICKEYBYTES 1229
#define PQMAGIC_NEV_1024_769_SECRETKEYBYTES 2490
#define PQMAGIC_NEV_1024_769_CIPHERTEXTBYTES 1229
#define PQMAGIC_NEV_1024_769_BYTES 32
int pqmagic_nev_1024_769_std_kem_cca_keygen(uint8_t *pk, uint8_t *sk);
int pqmagic_nev_1024_769_std_kem_cca_enc(uint8_t *ss, uint8_t *ct, const uint8_t *pk);
int pqmagic_nev_1024_769_std_kem_cca_dec(uint8_t *ss, uint8_t *ct, uint8_t *sk);

#define PQMAGIC_NEV_2048_769_PUBLICKEYBYTES 2458
#define PQMAGIC_NEV_2048_769_SECRETKEYBYTES 4980
#define PQMAGIC_NEV_2048_769_CIPHERTEXTBYTES 2458
#define PQMAGIC_NEV_2048_769_BYTES 64
int pqmagic_nev_2048_769_std_kem_cca_keygen(uint8_t *pk, uint8_t *sk);
int pqmagic_nev_2048_769_std_kem_cca_enc(uint8_t *ss, uint8_t *ct, const uint8_t *pk);
int pqmagic_nev_2048_769_std_kem_cca_dec(uint8_t *ss, uint8_t *ct, uint8_t *sk);

#define PQMAGIC_NEV_AKE_512_769_C_PUBLICKEYBYTES 615
#define PQMAGIC_NEV_AKE_512_769_C_SECRETKEYBYTES 1246
#define PQMAGIC_NEV_AKE_512_769_C_M1_BYTES 1127
#define PQMAGIC_NEV_AKE_512_769_C_M2_BYTES 1127
#define PQMAGIC_NEV_AKE_512_769_C_STATE_BYTES 1758
#define PQMAGIC_NEV_AKE_512_769_C_BYTES 16
int pqmagic_nev_ake_512_769_c_std_ake_party_keygen(uint8_t *pk, uint8_t *sk);
void pqmagic_nev_ake_512_769_c_std_ake_keygen(uint8_t *pki, uint8_t *ski, uint8_t *pkj, uint8_t *skj);
void pqmagic_nev_ake_512_769_c_std_ake_init(uint8_t *message, uint8_t *state, const uint8_t *ski, const uint8_t *pkj);
void pqmagic_nev_ake_512_769_c_std_ake_der_response(uint8_t *response, uint8_t *key, const uint8_t *idi, const uint8_t *idj, const uint8_t *skj, const uint8_t *pki, const uint8_t *message);
void pqmagic_nev_ake_512_769_c_std_ake_der_init(uint8_t *key, const uint8_t *idi, const uint8_t *idj, const uint8_t *ski, const uint8_t *pkj, const uint8_t *state, const uint8_t *response);

#define PQMAGIC_NEV_AKE_1024_769_C_PUBLICKEYBYTES 1229
#define PQMAGIC_NEV_AKE_1024_769_C_SECRETKEYBYTES 2490
#define PQMAGIC_NEV_AKE_1024_769_C_M1_BYTES 2253
#define PQMAGIC_NEV_AKE_1024_769_C_M2_BYTES 2253
#define PQMAGIC_NEV_AKE_1024_769_C_STATE_BYTES 3514
#define PQMAGIC_NEV_AKE_1024_769_C_BYTES 32
int pqmagic_nev_ake_1024_769_c_std_ake_party_keygen(uint8_t *pk, uint8_t *sk);
void pqmagic_nev_ake_1024_769_c_std_ake_keygen(uint8_t *pki, uint8_t *ski, uint8_t *pkj, uint8_t *skj);
void pqmagic_nev_ake_1024_769_c_std_ake_init(uint8_t *message, uint8_t *state, const uint8_t *ski, const uint8_t *pkj);
void pqmagic_nev_ake_1024_769_c_std_ake_der_response(uint8_t *response, uint8_t *key, const uint8_t *idi, const uint8_t *idj, const uint8_t *skj, const uint8_t *pki, const uint8_t *message);
void pqmagic_nev_ake_1024_769_c_std_ake_der_init(uint8_t *key, const uint8_t *idi, const uint8_t *idj, const uint8_t *ski, const uint8_t *pkj, const uint8_t *state, const uint8_t *response);

#define PQMAGIC_NEV_AKE_2048_769_C_PUBLICKEYBYTES 2458
#define PQMAGIC_NEV_AKE_2048_769_C_SECRETKEYBYTES 4980
#define PQMAGIC_NEV_AKE_2048_769_C_M1_BYTES 4506
#define PQMAGIC_NEV_AKE_2048_769_C_M2_BYTES 4506
#define PQMAGIC_NEV_AKE_2048_769_C_STATE_BYTES 7028
#define PQMAGIC_NEV_AKE_2048_769_C_BYTES 64
int pqmagic_nev_ake_2048_769_c_std_ake_party_keygen(uint8_t *pk, uint8_t *sk);
void pqmagic_nev_ake_2048_769_c_std_ake_keygen(uint8_t *pki, uint8_t *ski, uint8_t *pkj, uint8_t *skj);
void pqmagic_nev_ake_2048_769_c_std_ake_init(uint8_t *message, uint8_t *state, const uint8_t *ski, const uint8_t *pkj);
void pqmagic_nev_ake_2048_769_c_std_ake_der_response(uint8_t *response, uint8_t *key, const uint8_t *idi, const uint8_t *idj, const uint8_t *skj, const uint8_t *pki, const uint8_t *message);
void pqmagic_nev_ake_2048_769_c_std_ake_der_init(uint8_t *key, const uint8_t *idi, const uint8_t *idj, const uint8_t *ski, const uint8_t *pkj, const uint8_t *state, const uint8_t *response);

#define PQMAGIC_NEV_AKE_512_1409_PUBLICKEYBYTES 672
#define PQMAGIC_NEV_AKE_512_1409_SECRETKEYBYTES 1360
#define PQMAGIC_NEV_AKE_512_1409_M1_BYTES 1344
#define PQMAGIC_NEV_AKE_512_1409_M2_BYTES 1344
#define PQMAGIC_NEV_AKE_512_1409_STATE_BYTES 2032
#define PQMAGIC_NEV_AKE_512_1409_BYTES 16
int pqmagic_nev_ake_512_1409_std_ake_party_keygen(uint8_t *pk, uint8_t *sk);
void pqmagic_nev_ake_512_1409_std_ake_keygen(uint8_t *pki, uint8_t *ski, uint8_t *pkj, uint8_t *skj);
void pqmagic_nev_ake_512_1409_std_ake_init(uint8_t *message, uint8_t *state, const uint8_t *ski, const uint8_t *pkj);
void pqmagic_nev_ake_512_1409_std_ake_der_response(uint8_t *response, uint8_t *key, const uint8_t *idi, const uint8_t *idj, const uint8_t *skj, const uint8_t *pki, const uint8_t *message);
void pqmagic_nev_ake_512_1409_std_ake_der_init(uint8_t *key, const uint8_t *idi, const uint8_t *idj, const uint8_t *ski, const uint8_t *pkj, const uint8_t *state, const uint8_t *response);

#define PQMAGIC_NEV_AKE_1024_1409_PUBLICKEYBYTES 1344
#define PQMAGIC_NEV_AKE_1024_1409_SECRETKEYBYTES 2720
#define PQMAGIC_NEV_AKE_1024_1409_M1_BYTES 2688
#define PQMAGIC_NEV_AKE_1024_1409_M2_BYTES 2688
#define PQMAGIC_NEV_AKE_1024_1409_STATE_BYTES 4064
#define PQMAGIC_NEV_AKE_1024_1409_BYTES 32
int pqmagic_nev_ake_1024_1409_std_ake_party_keygen(uint8_t *pk, uint8_t *sk);
void pqmagic_nev_ake_1024_1409_std_ake_keygen(uint8_t *pki, uint8_t *ski, uint8_t *pkj, uint8_t *skj);
void pqmagic_nev_ake_1024_1409_std_ake_init(uint8_t *message, uint8_t *state, const uint8_t *ski, const uint8_t *pkj);
void pqmagic_nev_ake_1024_1409_std_ake_der_response(uint8_t *response, uint8_t *key, const uint8_t *idi, const uint8_t *idj, const uint8_t *skj, const uint8_t *pki, const uint8_t *message);
void pqmagic_nev_ake_1024_1409_std_ake_der_init(uint8_t *key, const uint8_t *idi, const uint8_t *idj, const uint8_t *ski, const uint8_t *pkj, const uint8_t *state, const uint8_t *response);

#define PQMAGIC_NEV_AKE_2048_1409_PUBLICKEYBYTES 2688
#define PQMAGIC_NEV_AKE_2048_1409_SECRETKEYBYTES 5440
#define PQMAGIC_NEV_AKE_2048_1409_M1_BYTES 5376
#define PQMAGIC_NEV_AKE_2048_1409_M2_BYTES 5376
#define PQMAGIC_NEV_AKE_2048_1409_STATE_BYTES 8128
#define PQMAGIC_NEV_AKE_2048_1409_BYTES 64
int pqmagic_nev_ake_2048_1409_std_ake_party_keygen(uint8_t *pk, uint8_t *sk);
void pqmagic_nev_ake_2048_1409_std_ake_keygen(uint8_t *pki, uint8_t *ski, uint8_t *pkj, uint8_t *skj);
void pqmagic_nev_ake_2048_1409_std_ake_init(uint8_t *message, uint8_t *state, const uint8_t *ski, const uint8_t *pkj);
void pqmagic_nev_ake_2048_1409_std_ake_der_response(uint8_t *response, uint8_t *key, const uint8_t *idi, const uint8_t *idj, const uint8_t *skj, const uint8_t *pki, const uint8_t *message);
void pqmagic_nev_ake_2048_1409_std_ake_der_init(uint8_t *key, const uint8_t *idi, const uint8_t *idj, const uint8_t *ski, const uint8_t *pkj, const uint8_t *state, const uint8_t *response);

#define PQMAGIC_NEV_AKE_512_769_PUBLICKEYBYTES 615
#define PQMAGIC_NEV_AKE_512_769_SECRETKEYBYTES 1246
#define PQMAGIC_NEV_AKE_512_769_M1_BYTES 1230
#define PQMAGIC_NEV_AKE_512_769_M2_BYTES 1230
#define PQMAGIC_NEV_AKE_512_769_STATE_BYTES 1861
#define PQMAGIC_NEV_AKE_512_769_BYTES 16
int pqmagic_nev_ake_512_769_std_ake_party_keygen(uint8_t *pk, uint8_t *sk);
void pqmagic_nev_ake_512_769_std_ake_keygen(uint8_t *pki, uint8_t *ski, uint8_t *pkj, uint8_t *skj);
void pqmagic_nev_ake_512_769_std_ake_init(uint8_t *message, uint8_t *state, const uint8_t *ski, const uint8_t *pkj);
void pqmagic_nev_ake_512_769_std_ake_der_response(uint8_t *response, uint8_t *key, const uint8_t *idi, const uint8_t *idj, const uint8_t *skj, const uint8_t *pki, const uint8_t *message);
void pqmagic_nev_ake_512_769_std_ake_der_init(uint8_t *key, const uint8_t *idi, const uint8_t *idj, const uint8_t *ski, const uint8_t *pkj, const uint8_t *state, const uint8_t *response);

#define PQMAGIC_NEV_AKE_1024_769_PUBLICKEYBYTES 1229
#define PQMAGIC_NEV_AKE_1024_769_SECRETKEYBYTES 2490
#define PQMAGIC_NEV_AKE_1024_769_M1_BYTES 2458
#define PQMAGIC_NEV_AKE_1024_769_M2_BYTES 2458
#define PQMAGIC_NEV_AKE_1024_769_STATE_BYTES 3719
#define PQMAGIC_NEV_AKE_1024_769_BYTES 32
int pqmagic_nev_ake_1024_769_std_ake_party_keygen(uint8_t *pk, uint8_t *sk);
void pqmagic_nev_ake_1024_769_std_ake_keygen(uint8_t *pki, uint8_t *ski, uint8_t *pkj, uint8_t *skj);
void pqmagic_nev_ake_1024_769_std_ake_init(uint8_t *message, uint8_t *state, const uint8_t *ski, const uint8_t *pkj);
void pqmagic_nev_ake_1024_769_std_ake_der_response(uint8_t *response, uint8_t *key, const uint8_t *idi, const uint8_t *idj, const uint8_t *skj, const uint8_t *pki, const uint8_t *message);
void pqmagic_nev_ake_1024_769_std_ake_der_init(uint8_t *key, const uint8_t *idi, const uint8_t *idj, const uint8_t *ski, const uint8_t *pkj, const uint8_t *state, const uint8_t *response);

#define PQMAGIC_NEV_AKE_2048_769_PUBLICKEYBYTES 2458
#define PQMAGIC_NEV_AKE_2048_769_SECRETKEYBYTES 4980
#define PQMAGIC_NEV_AKE_2048_769_M1_BYTES 4916
#define PQMAGIC_NEV_AKE_2048_769_M2_BYTES 4916
#define PQMAGIC_NEV_AKE_2048_769_STATE_BYTES 7438
#define PQMAGIC_NEV_AKE_2048_769_BYTES 64
int pqmagic_nev_ake_2048_769_std_ake_party_keygen(uint8_t *pk, uint8_t *sk);
void pqmagic_nev_ake_2048_769_std_ake_keygen(uint8_t *pki, uint8_t *ski, uint8_t *pkj, uint8_t *skj);
void pqmagic_nev_ake_2048_769_std_ake_init(uint8_t *message, uint8_t *state, const uint8_t *ski, const uint8_t *pkj);
void pqmagic_nev_ake_2048_769_std_ake_der_response(uint8_t *response, uint8_t *key, const uint8_t *idi, const uint8_t *idj, const uint8_t *skj, const uint8_t *pki, const uint8_t *message);
void pqmagic_nev_ake_2048_769_std_ake_der_init(uint8_t *key, const uint8_t *idi, const uint8_t *idj, const uint8_t *ski, const uint8_t *pkj, const uint8_t *state, const uint8_t *response);

#define PQMAGIC_AIGIS_SIG_PLUS_1_PUBLICKEYBYTES 928
#define PQMAGIC_AIGIS_SIG_PLUS_1_SECRETKEYBYTES 2800
#define PQMAGIC_AIGIS_SIG_PLUS_1_SIGBYTES 2015
int pqmagic_aigis_sig_plus_1_std_msig_keygen(unsigned char *pk, unsigned char *sk);
int pqmagic_aigis_sig_plus_1_std_msig_sign(unsigned char *sk, unsigned char *message, unsigned long long message_length, unsigned char *signature, unsigned long long *signature_length);
int pqmagic_aigis_sig_plus_1_std_msig_verf(unsigned char *pk, unsigned char *signature, unsigned long long signature_length, unsigned char *message, unsigned long long message_length);

#define PQMAGIC_AIGIS_SIG_PLUS_2_PUBLICKEYBYTES 1824
#define PQMAGIC_AIGIS_SIG_PLUS_2_SECRETKEYBYTES 4976
#define PQMAGIC_AIGIS_SIG_PLUS_2_SIGBYTES 4533
int pqmagic_aigis_sig_plus_2_std_msig_keygen(unsigned char *pk, unsigned char *sk);
int pqmagic_aigis_sig_plus_2_std_msig_sign(unsigned char *sk, unsigned char *message, unsigned long long message_length, unsigned char *signature, unsigned long long *signature_length);
int pqmagic_aigis_sig_plus_2_std_msig_verf(unsigned char *pk, unsigned char *signature, unsigned long long signature_length, unsigned char *message, unsigned long long message_length);

#define PQMAGIC_AIGIS_SIG_PLUS_3_PUBLICKEYBYTES 4672
#define PQMAGIC_AIGIS_SIG_PLUS_3_SECRETKEYBYTES 8800
#define PQMAGIC_AIGIS_SIG_PLUS_3_SIGBYTES 9134
int pqmagic_aigis_sig_plus_3_std_msig_keygen(unsigned char *pk, unsigned char *sk);
int pqmagic_aigis_sig_plus_3_std_msig_sign(unsigned char *sk, unsigned char *message, unsigned long long message_length, unsigned char *signature, unsigned long long *signature_length);
int pqmagic_aigis_sig_plus_3_std_msig_verf(unsigned char *pk, unsigned char *signature, unsigned long long signature_length, unsigned char *message, unsigned long long message_length);

#define PQMAGIC_QIMEN_PIKE_NGCC_1_PUBLICKEYBYTES 389
#define PQMAGIC_QIMEN_PIKE_NGCC_1_SECRETKEYBYTES 472
#define PQMAGIC_QIMEN_PIKE_NGCC_1_CIPHERTEXTBYTES 602
#define PQMAGIC_QIMEN_PIKE_NGCC_1_BYTES 32
#define PQMAGIC_QIMEN_PIKE_NGCC_2_PUBLICKEYBYTES 592
#define PQMAGIC_QIMEN_PIKE_NGCC_2_SECRETKEYBYTES 734
#define PQMAGIC_QIMEN_PIKE_NGCC_2_CIPHERTEXTBYTES 882
#define PQMAGIC_QIMEN_PIKE_NGCC_2_BYTES 32
#define PQMAGIC_QIMEN_PIKE_NGCC_3_PUBLICKEYBYTES 1198
#define PQMAGIC_QIMEN_PIKE_NGCC_3_SECRETKEYBYTES 1497
#define PQMAGIC_QIMEN_PIKE_NGCC_3_CIPHERTEXTBYTES 1746
#define PQMAGIC_QIMEN_PIKE_NGCC_3_BYTES 64

unsigned long long pqmagic_qimen_pike_ngcc_1_std_kem_get_pk_len_bytes(void);
unsigned long long pqmagic_qimen_pike_ngcc_1_std_kem_get_sk_len_bytes(void);
unsigned long long pqmagic_qimen_pike_ngcc_1_std_kem_get_ss_len_bytes(void);
unsigned long long pqmagic_qimen_pike_ngcc_1_std_kem_get_ct_len_bytes(void);
int pqmagic_qimen_pike_ngcc_1_std_kem_keygen(unsigned char *pk, unsigned long long *pk_len_bytes, unsigned char *sk, unsigned long long *sk_len_bytes);
int pqmagic_qimen_pike_ngcc_1_std_kem_enc(unsigned char *pk, unsigned long long pk_len_bytes, unsigned char *ss, unsigned long long *ss_len_bytes, unsigned char *ct, unsigned long long *ct_len_bytes);
int pqmagic_qimen_pike_ngcc_1_std_kem_dec(unsigned char *sk, unsigned long long sk_len_bytes, unsigned char *ct, unsigned long long ct_len_bytes, unsigned char *ss, unsigned long long *ss_len_bytes);

unsigned long long pqmagic_qimen_pike_ngcc_2_std_kem_get_pk_len_bytes(void);
unsigned long long pqmagic_qimen_pike_ngcc_2_std_kem_get_sk_len_bytes(void);
unsigned long long pqmagic_qimen_pike_ngcc_2_std_kem_get_ss_len_bytes(void);
unsigned long long pqmagic_qimen_pike_ngcc_2_std_kem_get_ct_len_bytes(void);
int pqmagic_qimen_pike_ngcc_2_std_kem_keygen(unsigned char *pk, unsigned long long *pk_len_bytes, unsigned char *sk, unsigned long long *sk_len_bytes);
int pqmagic_qimen_pike_ngcc_2_std_kem_enc(unsigned char *pk, unsigned long long pk_len_bytes, unsigned char *ss, unsigned long long *ss_len_bytes, unsigned char *ct, unsigned long long *ct_len_bytes);
int pqmagic_qimen_pike_ngcc_2_std_kem_dec(unsigned char *sk, unsigned long long sk_len_bytes, unsigned char *ct, unsigned long long ct_len_bytes, unsigned char *ss, unsigned long long *ss_len_bytes);

unsigned long long pqmagic_qimen_pike_ngcc_3_std_kem_get_pk_len_bytes(void);
unsigned long long pqmagic_qimen_pike_ngcc_3_std_kem_get_sk_len_bytes(void);
unsigned long long pqmagic_qimen_pike_ngcc_3_std_kem_get_ss_len_bytes(void);
unsigned long long pqmagic_qimen_pike_ngcc_3_std_kem_get_ct_len_bytes(void);
int pqmagic_qimen_pike_ngcc_3_std_kem_keygen(unsigned char *pk, unsigned long long *pk_len_bytes, unsigned char *sk, unsigned long long *sk_len_bytes);
int pqmagic_qimen_pike_ngcc_3_std_kem_enc(unsigned char *pk, unsigned long long pk_len_bytes, unsigned char *ss, unsigned long long *ss_len_bytes, unsigned char *ct, unsigned long long *ct_len_bytes);
int pqmagic_qimen_pike_ngcc_3_std_kem_dec(unsigned char *sk, unsigned long long sk_len_bytes, unsigned char *ct, unsigned long long ct_len_bytes, unsigned char *ss, unsigned long long *ss_len_bytes);

unsigned long long pqmagic_resolved_alpha_160f_std_sig_get_pk_len_bytes(void);
unsigned long long pqmagic_resolved_alpha_160f_std_sig_get_sk_len_bytes(void);
unsigned long long pqmagic_resolved_alpha_160f_std_sig_get_sn_len_bytes(void);
int pqmagic_resolved_alpha_160f_std_sig_keygen(unsigned char *pk, unsigned long long *pk_length, unsigned char *sk, unsigned long long *sk_length);
int pqmagic_resolved_alpha_160f_std_sig_sign(unsigned char *sk, unsigned long long sk_length, unsigned char *message, unsigned long long message_length, unsigned char *signature, unsigned long long *signature_length);
int pqmagic_resolved_alpha_160f_std_sig_verify(unsigned char *pk, unsigned long long pk_length, unsigned char *signature, unsigned long long signature_length, unsigned char *message, unsigned long long message_length);

unsigned long long pqmagic_resolved_alpha_160s_std_sig_get_pk_len_bytes(void);
unsigned long long pqmagic_resolved_alpha_160s_std_sig_get_sk_len_bytes(void);
unsigned long long pqmagic_resolved_alpha_160s_std_sig_get_sn_len_bytes(void);
int pqmagic_resolved_alpha_160s_std_sig_keygen(unsigned char *pk, unsigned long long *pk_length, unsigned char *sk, unsigned long long *sk_length);
int pqmagic_resolved_alpha_160s_std_sig_sign(unsigned char *sk, unsigned long long sk_length, unsigned char *message, unsigned long long message_length, unsigned char *signature, unsigned long long *signature_length);
int pqmagic_resolved_alpha_160s_std_sig_verify(unsigned char *pk, unsigned long long pk_length, unsigned char *signature, unsigned long long signature_length, unsigned char *message, unsigned long long message_length);

unsigned long long pqmagic_resolved_alpha_256f_std_sig_get_pk_len_bytes(void);
unsigned long long pqmagic_resolved_alpha_256f_std_sig_get_sk_len_bytes(void);
unsigned long long pqmagic_resolved_alpha_256f_std_sig_get_sn_len_bytes(void);
int pqmagic_resolved_alpha_256f_std_sig_keygen(unsigned char *pk, unsigned long long *pk_length, unsigned char *sk, unsigned long long *sk_length);
int pqmagic_resolved_alpha_256f_std_sig_sign(unsigned char *sk, unsigned long long sk_length, unsigned char *message, unsigned long long message_length, unsigned char *signature, unsigned long long *signature_length);
int pqmagic_resolved_alpha_256f_std_sig_verify(unsigned char *pk, unsigned long long pk_length, unsigned char *signature, unsigned long long signature_length, unsigned char *message, unsigned long long message_length);

unsigned long long pqmagic_resolved_alpha_256s_std_sig_get_pk_len_bytes(void);
unsigned long long pqmagic_resolved_alpha_256s_std_sig_get_sk_len_bytes(void);
unsigned long long pqmagic_resolved_alpha_256s_std_sig_get_sn_len_bytes(void);
int pqmagic_resolved_alpha_256s_std_sig_keygen(unsigned char *pk, unsigned long long *pk_length, unsigned char *sk, unsigned long long *sk_length);
int pqmagic_resolved_alpha_256s_std_sig_sign(unsigned char *sk, unsigned long long sk_length, unsigned char *message, unsigned long long message_length, unsigned char *signature, unsigned long long *signature_length);
int pqmagic_resolved_alpha_256s_std_sig_verify(unsigned char *pk, unsigned long long pk_length, unsigned char *signature, unsigned long long signature_length, unsigned char *message, unsigned long long message_length);

unsigned long long pqmagic_resolved_alpha_384f_std_sig_get_pk_len_bytes(void);
unsigned long long pqmagic_resolved_alpha_384f_std_sig_get_sk_len_bytes(void);
unsigned long long pqmagic_resolved_alpha_384f_std_sig_get_sn_len_bytes(void);
int pqmagic_resolved_alpha_384f_std_sig_keygen(unsigned char *pk, unsigned long long *pk_length, unsigned char *sk, unsigned long long *sk_length);
int pqmagic_resolved_alpha_384f_std_sig_sign(unsigned char *sk, unsigned long long sk_length, unsigned char *message, unsigned long long message_length, unsigned char *signature, unsigned long long *signature_length);
int pqmagic_resolved_alpha_384f_std_sig_verify(unsigned char *pk, unsigned long long pk_length, unsigned char *signature, unsigned long long signature_length, unsigned char *message, unsigned long long message_length);

unsigned long long pqmagic_resolved_alpha_384s_std_sig_get_pk_len_bytes(void);
unsigned long long pqmagic_resolved_alpha_384s_std_sig_get_sk_len_bytes(void);
unsigned long long pqmagic_resolved_alpha_384s_std_sig_get_sn_len_bytes(void);
int pqmagic_resolved_alpha_384s_std_sig_keygen(unsigned char *pk, unsigned long long *pk_length, unsigned char *sk, unsigned long long *sk_length);
int pqmagic_resolved_alpha_384s_std_sig_sign(unsigned char *sk, unsigned long long sk_length, unsigned char *message, unsigned long long message_length, unsigned char *signature, unsigned long long *signature_length);
int pqmagic_resolved_alpha_384s_std_sig_verify(unsigned char *pk, unsigned long long pk_length, unsigned char *signature, unsigned long long signature_length, unsigned char *message, unsigned long long message_length);

unsigned long long pqmagic_resolved_alpha_512f_std_sig_get_pk_len_bytes(void);
unsigned long long pqmagic_resolved_alpha_512f_std_sig_get_sk_len_bytes(void);
unsigned long long pqmagic_resolved_alpha_512f_std_sig_get_sn_len_bytes(void);
int pqmagic_resolved_alpha_512f_std_sig_keygen(unsigned char *pk, unsigned long long *pk_length, unsigned char *sk, unsigned long long *sk_length);
int pqmagic_resolved_alpha_512f_std_sig_sign(unsigned char *sk, unsigned long long sk_length, unsigned char *message, unsigned long long message_length, unsigned char *signature, unsigned long long *signature_length);
int pqmagic_resolved_alpha_512f_std_sig_verify(unsigned char *pk, unsigned long long pk_length, unsigned char *signature, unsigned long long signature_length, unsigned char *message, unsigned long long message_length);

unsigned long long pqmagic_resolved_alpha_512s_std_sig_get_pk_len_bytes(void);
unsigned long long pqmagic_resolved_alpha_512s_std_sig_get_sk_len_bytes(void);
unsigned long long pqmagic_resolved_alpha_512s_std_sig_get_sn_len_bytes(void);
int pqmagic_resolved_alpha_512s_std_sig_keygen(unsigned char *pk, unsigned long long *pk_length, unsigned char *sk, unsigned long long *sk_length);
int pqmagic_resolved_alpha_512s_std_sig_sign(unsigned char *sk, unsigned long long sk_length, unsigned char *message, unsigned long long message_length, unsigned char *signature, unsigned long long *signature_length);
int pqmagic_resolved_alpha_512s_std_sig_verify(unsigned char *pk, unsigned long long pk_length, unsigned char *signature, unsigned long long signature_length, unsigned char *message, unsigned long long message_length);

#ifdef __cplusplus
}
#endif

#endif
