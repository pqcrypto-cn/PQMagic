/*
 * Modified by PQMagic Dev Team:
 *   - 2026-11: Update reference algorithm regression checks for the hardened implementation. (6c7f559)
 *
 * Original: nev-ake NGCC submission reference implementation,
 * imported into PQMagic in commit 00cca23.
 * No explicit license for this file was identified in the imported
 * submission. This modification notice does not assign a new license.
 */

#include <stdio.h>
#include <string.h>

#include "ake.h"
#include "api.h"
#include "kat_test/KEX_AlgorithmInstance.h"

int main(void)
{
    unsigned char initiator_pk[KEM_PUBLICKEYBYTES];
    unsigned char initiator_sk[KEM_SECRETKEYBYTES];
    unsigned char responder_pk[KEM_PUBLICKEYBYTES];
    unsigned char responder_sk[KEM_SECRETKEYBYTES];
    unsigned char first_message[AKE_M1_BYTES];
    unsigned char initiator_state[AKE_ST_BYTES];
    unsigned char second_message[AKE_M2_BYTES];
    unsigned char initiator_key[SEED_BYTES];
    unsigned char responder_key[SEED_BYTES];
    unsigned char initiator_id[SEED_BYTES] = {1};
    unsigned char responder_id[SEED_BYTES] = {2};

    ake_keygen(initiator_pk, initiator_sk, responder_pk, responder_sk);
    ake_init(first_message, initiator_state, initiator_sk, responder_pk);
    ake_der_response(second_message, responder_key, initiator_id, responder_id,
                     responder_sk, initiator_pk, first_message);
    ake_der_init(initiator_key, initiator_id, responder_id, initiator_sk,
                 responder_pk, initiator_state, second_message);

    if (memcmp(initiator_key, responder_key, sizeof(initiator_key)) != 0) {
        fputs("NEV-AKE session-key mismatch\n", stderr);
        return 1;
    }

    responder_id[0] ^= 1;
    ake_der_init(initiator_key, initiator_id, responder_id, initiator_sk,
                 responder_pk, initiator_state, second_message);
    if (memcmp(initiator_key, responder_key, sizeof(initiator_key)) == 0) {
        fputs("NEV-AKE did not bind the supplied peer identity\n", stderr);
        return 1;
    }
    unsigned long long state_length = 1, message_length = 1, key_length = 1;
    if (kex_generate_pass1_msg_a(initiator_sk, AKE_SK_BYTES - 1,
            responder_pk, AKE_PK_BYTES, initiator_state, &state_length,
            first_message, &message_length) >= 0 || state_length || message_length ||
        kex_generate_pass2_msg_b(responder_sk, AKE_SK_BYTES, initiator_pk, AKE_PK_BYTES,
            first_message, AKE_M1_BYTES - 1, responder_key, &state_length,
            second_message, &message_length) >= 0 || state_length || message_length ||
        kex_derive_ss_a(initiator_sk, AKE_SK_BYTES, responder_pk, AKE_PK_BYTES,
            second_message, AKE_M2_BYTES - 1, initiator_state, AKE_ST_BYTES,
            initiator_key, &key_length) >= 0 || key_length) {
        fputs("NEV-AKE accepted a truncated input\n", stderr);
        return 1;
    }
    puts("NEV-AKE correctness, identity and length checks passed");
    return 0;
}
