/*
 * Modified by PQMagic Dev Team:
 *   - 2026-11: Update reference algorithm regression checks for the hardened implementation. (6c7f559)
 *
 * Original: QIMEN-PIKE submission, incorporating PIKE and SQIsign.
 * Upstream license: Apache-2.0 at kem/qimen-pike/std/LICENSE;
 * retain component-specific notices and COPYING.LGPL for DPE.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "KEM_AlgorithmInstance.h"
#include "pike_compressed.h"

int main(void)
{
    const size_t public_key_bytes = (size_t)kem_get_pk_len_bytes();
    const size_t secret_key_bytes = (size_t)kem_get_sk_len_bytes();
    const size_t ciphertext_bytes = (size_t)kem_get_ct_len_bytes();
    const size_t shared_secret_bytes = (size_t)kem_get_ss_len_bytes();
    unsigned char *public_key = malloc(public_key_bytes);
    unsigned char *secret_key = malloc(secret_key_bytes);
    unsigned char *ciphertext = malloc(ciphertext_bytes);
    unsigned char *encapsulated = malloc(shared_secret_bytes);
    unsigned char *decapsulated = malloc(shared_secret_bytes);
    unsigned long long actual_public_key_bytes = 0;
    unsigned long long actual_secret_key_bytes = 0;
    unsigned long long actual_ciphertext_bytes = 0;
    unsigned long long actual_encapsulated_bytes = 0;
    unsigned long long actual_decapsulated_bytes = 0;
    int result = 1;

    if (public_key == NULL || secret_key == NULL || ciphertext == NULL ||
        encapsulated == NULL || decapsulated == NULL) {
        fputs("QIMEN-PIKE allocation failed\n", stderr);
        goto cleanup;
    }
    if (kem_keygen(public_key, &actual_public_key_bytes,
                   secret_key, &actual_secret_key_bytes) != 0 ||
        kem_enc(public_key, actual_public_key_bytes,
                encapsulated, &actual_encapsulated_bytes,
                ciphertext, &actual_ciphertext_bytes) != 0 ||
        kem_dec(secret_key, actual_secret_key_bytes,
                ciphertext, actual_ciphertext_bytes,
                decapsulated, &actual_decapsulated_bytes) != 0) {
        fputs("QIMEN-PIKE operation failed\n", stderr);
        goto cleanup;
    }
    if (actual_public_key_bytes != public_key_bytes ||
        actual_secret_key_bytes != secret_key_bytes ||
        actual_ciphertext_bytes != ciphertext_bytes ||
        actual_encapsulated_bytes != shared_secret_bytes ||
        actual_decapsulated_bytes != shared_secret_bytes ||
        memcmp(encapsulated, decapsulated, shared_secret_bytes) != 0) {
        fputs("QIMEN-PIKE result mismatch\n", stderr);
        goto cleanup;
    }

    /* x + p decodes to the same field element: the original implementation
     * accepted these byte-distinct ciphertexts and returned the honest key. */
    unsigned char prime[FP_ENCODED_BYTES] = {0};
    fp_t minus_one;
    fp_set_one(&minus_one);
    fp_neg(&minus_one, &minus_one);
    fp_encode(prime, &minus_one);
    unsigned int carry = 1;
    for (size_t i = 0; i < sizeof(prime); ++i) {
        unsigned int sum = prime[i] + carry;
        prime[i] = (unsigned char)sum;
        carry = sum >> 8;
    }
    for (size_t field = 0; field < 8; ++field) {
        size_t offset = field * FP_ENCODED_BYTES;
        unsigned char saved[FP_ENCODED_BYTES];
        memcpy(saved, ciphertext + offset, sizeof(saved));
        carry = 0;
        for (size_t i = 0; i < sizeof(prime); ++i) {
            unsigned int sum = saved[i] + prime[i] + carry;
            ciphertext[offset + i] = (unsigned char)sum;
            carry = sum >> 8;
        }
        if (carry) {
            fputs("QIMEN-PIKE alias fixture overflowed its field slot\n", stderr);
            goto cleanup;
        }
        int status = kem_dec(secret_key, secret_key_bytes, ciphertext, ciphertext_bytes,
                             decapsulated, &actual_decapsulated_bytes);
        memcpy(ciphertext + offset, saved, sizeof(saved));
        if (status == 0 || actual_decapsulated_bytes != 0) {
            fputs("QIMEN-PIKE accepted a ciphertext encoding alias\n", stderr);
            goto cleanup;
        }
    }
#if NGCC_PIKE_LEVEL == 1
    ciphertext[FP_ENCODED_BYTES - 1] ^= 1; /* Unread high byte of a field slot. */
    if (kem_dec(secret_key, secret_key_bytes, ciphertext, ciphertext_bytes,
                 decapsulated, &actual_decapsulated_bytes) == 0 || actual_decapsulated_bytes != 0) {
        fputs("QIMEN-PIKE accepted nonzero field padding\n", stderr);
        goto cleanup;
    }
    ciphertext[FP_ENCODED_BYTES - 1] ^= 1;
#endif
    for (size_t hint = 0; hint < 4; ++hint) {
        size_t offset = 8 * FP_ENCODED_BYTES + hint * sizeof(int);
        unsigned char saved[sizeof(int)];
        memcpy(saved, ciphertext + offset, sizeof(saved));
        memset(ciphertext + offset, 0xff, sizeof(saved));
        int status = kem_dec(secret_key, secret_key_bytes, ciphertext, ciphertext_bytes,
                             decapsulated, &actual_decapsulated_bytes);
        memcpy(ciphertext + offset, saved, sizeof(saved));
        if (status == 0 || actual_decapsulated_bytes != 0) {
            fputs("QIMEN-PIKE accepted a negative hint\n", stderr);
            goto cleanup;
        }
    }
    /* Zero public keys used to enter an unbounded basis search. */
    memset(public_key, 0, public_key_bytes);
    if (kem_enc(public_key, public_key_bytes, encapsulated, &actual_encapsulated_bytes,
                 ciphertext, &actual_ciphertext_bytes) == 0 || actual_encapsulated_bytes != 0) {
        fputs("QIMEN-PIKE accepted a zero public key\n", stderr);
        goto cleanup;
    }
    /* A simple independent Lucas recurrence checks both ladder arms. */
    fp_t x, previous, current, next, actual, two;
    fp_set_small(&x, 7);
    fp_set_small(&two, 2);
    fp_copy(&previous, &two);
    fp_copy(&current, &x);
    for (digit_t exponent = 0; exponent <= 32; ++exponent) {
        lucas_sequence(&actual, &x, &exponent, 1);
        if (!fp_is_equal(&actual, &previous)) {
            fputs("QIMEN-PIKE Lucas ladder mismatch\n", stderr);
            goto cleanup;
        }
        fp_mul(&next, &x, &current);
        fp_sub(&next, &next, &previous);
        fp_copy(&previous, &current);
        fp_copy(&current, &next);
    }
    puts("QIMEN-PIKE correctness, encoding, hint and ladder checks passed");
    result = 0;

cleanup:
    free(decapsulated);
    free(encapsulated);
    free(ciphertext);
    free(secret_key);
    free(public_key);
    return result;
}
