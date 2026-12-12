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

#ifndef API_H
#define API_H

#include "params.h"

#define CRYPTO_SECRETKEYBYTES  KEM_SECRETKEYBYTES
#define CRYPTO_PUBLICKEYBYTES  KEM_PUBLICKEYBYTES
#define CRYPTO_CIPHERTEXTBYTES KEM_CIPHERTEXTBYTES
#define CRYPTO_BYTES           KEM_SSBYTES

#define crypto_kem_keypair_internal AIGIS_ENC_NAMESPACE(keypair_internal)
int crypto_kem_keypair_internal(
    unsigned char *pk, 
    unsigned char *sk,
    const unsigned char *coins);

#define crypto_kem_keypair AIGIS_ENC_NAMESPACE(keypair)
int crypto_kem_keypair(unsigned char *pk, unsigned char *sk);

#define crypto_kem_enc_internal AIGIS_ENC_NAMESPACE(enc_internal)
int crypto_kem_enc_internal(
    unsigned char *ct,
    unsigned char *ss,
    const unsigned char *pk,
    const unsigned char *coins);

#define crypto_kem_enc AIGIS_ENC_NAMESPACE(enc)
int crypto_kem_enc(
    unsigned char *ct, 
    unsigned char *ss, 
    const unsigned char *pk);

#define crypto_kem_dec AIGIS_ENC_NAMESPACE(dec)
int crypto_kem_dec(
    unsigned char *ss, 
    const unsigned char *ct, 
    const unsigned char *sk);
#endif
