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


#ifndef __sm3_h__
#define __sm3_h__

#include "include/sm_config.h"

typedef struct _SM3_CTX
{
	uint32_t   digest[8];
	uint32_t   nblocks;                // How many blocks have been compressed. 
	uint8_t    block[SM3_BLOCK_SIZE];  // Store the rest data which not enougn one block
	uint32_t   num;                    // Record how many bytes in block[]

} SM3_CTX;

void sm3_init(SM3_CTX *ctx);
void sm3_update(SM3_CTX *ctx, const u1 *data, size_t data_len);
void sm3_final(SM3_CTX *ctx, u1 digest[SM3_DIGEST_LENGTH]);
void sm3_compress(u4 digest[8], const u1* block, u4 nblocks);
size_t sm3(const u1 *data, size_t datalen, u1 dgst[SM3_DIGEST_LENGTH]);


typedef struct _SM3_HMAC_CTX
{
	SM3_CTX sm3_ctx;
	u1 key[SM3_BLOCK_SIZE];

} SM3_HMAC_CTX;

void sm3_hmac_init(SM3_HMAC_CTX *ctx, const u1 *key, size_t key_len);
void sm3_hmac_update(SM3_HMAC_CTX *ctx, const u1 *data, size_t data_len);
void sm3_hmac_final(SM3_HMAC_CTX *ctx, u1 mac[SM3_HMAC_SIZE]);
size_t sm3_hmac(const u1 *data, size_t datalen, const u1 *key, size_t key_len, u1 mac[SM3_HMAC_SIZE]);


#endif // end of sm3.h

