/*
 * Modified by PQMagic Dev Team:
 *   - 2026-11: Align the ICCS expansion stream and its callers with the submitted construction. (45a9ae2)
 *   - 2026-11: Update reference algorithm regression checks for the hardened implementation. (6c7f559)
 *
 * Original: aigis-enc-plus NGCC submission reference implementation,
 * imported into PQMagic in commit 00cca23.
 * No explicit license for this file was identified in the imported
 * submission. This modification notice does not assign a new license.
 */

#include <stdio.h>
#include <string.h>

#include "api.h"
#include "kat_test/KEM_AlgorithmInstance.h"

#ifdef USE_NICCS_API
#include "kat_test/auxfunc.h"
DRNG_ctx drng_algorithm;
#endif

#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr, "Aigis-Enc+ regression failed at line %d\n", __LINE__); return 1; \
} } while (0)

int main(void)
{
    unsigned char public_key[KEM_PUBLICKEYBYTES];
    unsigned char secret_key[KEM_SECRETKEYBYTES];
    unsigned char ciphertext[KEM_CIPHERTEXTBYTES];
    unsigned char encapsulated[KEM_BYTES];
    unsigned char decapsulated[KEM_BYTES];
    unsigned char coins[SEED_BYTES] = {0};
    unsigned char expected[KEM_BYTES], transcript[SEED_BYTES + CT_BYTES];
#ifdef USE_NICCS_API
    CHECK(init_random_number(&drng_algorithm, coins, sizeof(coins)) == 0);
    /* PQMagic ICCS expansion uses the SM3-counter XOF, independent
     * of how its output is split across squeeze calls. */
    kdfstate state;
    unsigned char whole[96], split[96], xof[96];
    CHECK(pseudoXOF(sizeof(xof) * 8, coins, sizeof(coins) * 8, xof) == 0);
    kdf_init(&state, coins, sizeof(coins));
    kdf_squeezeblocks(whole, 3, &state);
    kdf_init(&state, coins, sizeof(coins));
    kdf_squeezeblocks(split, 1, &state);
    kdf_squeezeblocks(split + 32, 0, &state);
    kdf_squeezeblocks(split + 32, 2, &state);
    CHECK(memcmp(whole, xof, sizeof(xof)) == 0);
    CHECK(memcmp(split, xof, sizeof(xof)) == 0);
#endif

    if (mkem_keygen(public_key, secret_key) != 0 ||
        mkem_enc(public_key, encapsulated, ciphertext) != 0 ||
        mkem_dec(secret_key, ciphertext, decapsulated) != 0) {
        fputs("Aigis-Enc+ operation failed\n", stderr);
        return 1;
    }
    if (memcmp(encapsulated, decapsulated, sizeof(encapsulated)) != 0) {
        fputs("Aigis-Enc+ shared-secret mismatch\n", stderr);
        return 1;
    }

    CHECK(mdkem_enc(public_key, coins, encapsulated, ciphertext) == 0);
    CHECK(mkem_dec(secret_key, ciphertext, decapsulated) == 0);
    CHECK(memcmp(encapsulated, decapsulated, KEM_BYTES) == 0);
    for (size_t i = 0; i < CT_BYTES; i += CT_BYTES / 16) {
        ciphertext[i] ^= 1;
        memcpy(transcript, secret_key + SK_BYTES - SEED_BYTES, SEED_BYTES);
        memcpy(transcript + SEED_BYTES, ciphertext, CT_BYTES);
        KDF(expected, sizeof(expected), transcript, sizeof(transcript));
        CHECK(mkem_dec(secret_key, ciphertext, decapsulated) == 0);
        CHECK(memcmp(decapsulated, expected, KEM_BYTES) == 0);
        CHECK(memcmp(decapsulated, encapsulated, KEM_BYTES) != 0);
        ciphertext[i] ^= 1;
    }
    unsigned long long length = 123, ct_length = 123;
    CHECK(kem_dec(secret_key, SK_BYTES, ciphertext, CT_BYTES - 1,
                  decapsulated, &length) != 0 && length == 0);
    CHECK(kem_dec(secret_key, SK_BYTES - 1, ciphertext, CT_BYTES,
                  decapsulated, &length) != 0 && length == 0);
    CHECK(kem_enc(public_key, PK_BYTES - 1, encapsulated, &length,
                  ciphertext, &ct_length) != 0 && length == 0 && ct_length == 0);
    puts("Aigis-Enc+ correctness and rejection-key checks passed");
    return 0;
}
