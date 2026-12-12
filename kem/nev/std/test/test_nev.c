/*
 * Modified by PQMagic Dev Team:
 *   - 2026-11: Update reference algorithm regression checks for the hardened implementation. (6c7f559)
 *
 * Original: nev NGCC submission reference implementation,
 * imported into PQMagic in commit 00cca23.
 * No explicit license for this file was identified in the imported
 * submission. This modification notice does not assign a new license.
 */

#include <stdio.h>
#include <string.h>

#include "api.h"
#include "cca.h"
#include "kat_test/KEM_AlgorithmInstance.h"

int main(void)
{
    unsigned char public_key[KEM_PUBLICKEYBYTES];
    unsigned char secret_key[KEM_SECRETKEYBYTES];
    unsigned char ciphertext[KEM_CIPHERTEXTBYTES];
    unsigned char encapsulated[KEM_BYTES];
    unsigned char decapsulated[KEM_BYTES];

    if (kem_cca_keygen(public_key, secret_key) != 0 ||
        kem_cca_enc(encapsulated, ciphertext, public_key) != 0 ||
        kem_cca_dec(decapsulated, ciphertext, secret_key) != 0) {
        fputs("NEV operation failed\n", stderr);
        return 1;
    }
    if (memcmp(encapsulated, decapsulated, sizeof(encapsulated)) != 0) {
        fputs("NEV shared-secret mismatch\n", stderr);
        return 1;
    }

    unsigned long long length = 1, ct_length = 1;
    if (kem_dec(secret_key, KEM_SECRETKEYBYTES, ciphertext, KEM_CIPHERTEXTBYTES - 1,
                decapsulated, &length) == 0 || length != 0 ||
        kem_enc(public_key, KEM_PUBLICKEYBYTES - 1, encapsulated, &length,
                ciphertext, &ct_length) == 0 || length != 0 || ct_length != 0) {
        fputs("NEV accepted a truncated input\n", stderr);
        return 1;
    }
    puts("NEV correctness and length checks passed");
    return 0;
}
