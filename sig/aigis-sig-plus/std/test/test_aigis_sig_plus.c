#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "api.h"
#include "packing.h"
#include "SIG_AlgorithmInstance.h"
#include "drng.h"

#ifdef USE_ICCS
DRNG_ctx drng_algorithm;
#endif

#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr, "Aigis-Sig+ regression failed at line %d\n", __LINE__); return 1; \
} } while (0)

int main(void)
{
    static const unsigned char message[] = "PQMagic Aigis-Sig+ test";
    unsigned char public_key[SIG_PUBLICKEYBYTES];
    unsigned char secret_key[SIG_SECRETKEYBYTES];
    unsigned char signature[SIG_BYTES + 1], modified[SIG_BYTES + 1];
    unsigned long long signature_length = 0;

#ifdef USE_ICCS
    CHECK(init_random_number(&drng_algorithm, message, sizeof(message)) == 0);
#endif

    if (msig_keygen(public_key, secret_key) != 0 ||
        msig_sign(secret_key, (unsigned char *)message, sizeof(message),
                  signature, &signature_length) != 0 ||
        msig_verf(public_key, signature, signature_length,
                  (unsigned char *)message, sizeof(message)) != 0) {
        fputs("Aigis-Sig+ correctness test failed\n", stderr);
        return 1;
    }

    /* Each short allocation ends at the advertised length for ASan checks. */
    for (size_t length = 0; length < signature_length; ++length) {
        unsigned char *short_signature = malloc(length ? length : 1);
        CHECK(short_signature != NULL);
        memcpy(short_signature, signature, length);
        int accepted = msig_verf(public_key, short_signature, length,
                                 (unsigned char *)message, sizeof(message)) == 0;
        free(short_signature);
        CHECK(!accepted);
    }
    signature[signature_length] = 0;
    CHECK(msig_verf(public_key, signature, signature_length + 1,
                    (unsigned char *)message, sizeof(message)) != 0);
    CHECK(sig_sign(secret_key, SIG_SECRETKEYBYTES - 1, NULL, 0,
                   modified, &signature_length) != 0 && signature_length == 0);
    CHECK(sig_verify(public_key, SIG_PUBLICKEYBYTES - 1, signature, 0, NULL, 0) != 0);
    CHECK(msig_sign(secret_key, (unsigned char *)message, UINT64_MAX,
                    modified, &signature_length) != 0 && signature_length == 0);
    CHECK(msig_sign(secret_key, NULL, 0, signature, &signature_length) == 0);
    CHECK(msig_verf(public_key, signature, signature_length, NULL, 0) == 0);
    /* Repeated failures exercise the verification cleanup path. */
    signature[0] ^= 1;
    for (int i = 0; i < 16; ++i)
        CHECK(msig_verf(public_key, signature, signature_length, NULL, 0) != 0);

    polyvecl z = {0}, decoded_z;
    polyveck h = {0}, decoded_h;
    uint8_t seed[SEEDBYTES] = {0}, decoded_seed[SEEDBYTES];
    const size_t hint = PARAM_L * POLZ_SIZE_PACKED + SEEDBYTES;
    h.vec[0].coeffs[1] = h.vec[0].coeffs[7] = 1;
    size_t length = (size_t)pack_sig(signature, &z, seed, &h);
    CHECK(unpack_sig(&decoded_z, &decoded_h, decoded_seed, signature, length) == 0);
    memcpy(modified, signature, length);
    modified[hint] = 255; /* Out-of-range group count. */
    CHECK(unpack_sig(&decoded_z, &decoded_h, decoded_seed, modified, length) != 0);
    memcpy(modified, signature, length);
    modified[hint + 1] |= 0x80; /* Unused high nibble. */
    CHECK(unpack_sig(&decoded_z, &decoded_h, decoded_seed, modified, length) != 0);
    memcpy(modified, signature, length);
    modified[hint + 2] = 1 | (1 << 6); /* Duplicate positions. */
    modified[hint + 3] = 0;
    CHECK(unpack_sig(&decoded_z, &decoded_h, decoded_seed, modified, length) != 0);
    memset(modified + hint, 0xff, SIG_BYTES - hint); /* Excessive sum of counts. */
    modified[hint] = PARAM_K * PARAM_N / SEC;
    CHECK(unpack_sig(&decoded_z, &decoded_h, decoded_seed, modified, SIG_BYTES) != 0);

    struct {
        polyvecl sampled;
        uint8_t guard[sizeof(poly)];
    } sampler;
    uint8_t sampling_seed[SEEDBYTES + CRHBYTES] = {0};
    memset(sampler.guard, 0xa5, sizeof(sampler.guard));
    CHECK(polyvecl_uniform_gamma1(&sampler.sampled, sampling_seed, 0) == 0);
    for (size_t i = 0; i < sizeof(sampler.guard); ++i) CHECK(sampler.guard[i] == 0xa5);

    poly challenge;
    unpack_c(&challenge, seed);
    int negative = 0, nonzero = 0;
    for (size_t i = 0; i < PARAM_N; ++i) {
        negative += challenge.coeffs[i] == -1;
        nonzero += challenge.coeffs[i] != 0;
    }
    CHECK(nonzero == PARAM_C);
#if PARAM_C > 64
    CHECK(negative > 1 && negative < PARAM_C);
#endif
    puts("Aigis-Sig+ correctness and malformed-input checks passed");
    return 0;
}
