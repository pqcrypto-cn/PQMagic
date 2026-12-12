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

#ifndef PQMAGIC_HASH_H
#define PQMAGIC_HASH_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "include/sm_config.h"

/**
 * Perform SM3 hash.
 */
size_t sm3(const uint8_t *data, size_t datalen, uint8_t dgst[SM3_DIGEST_LENGTH]);

/**
 * Perform HMAC based on SM3 hash function.
 */
size_t sm3_hmac(
    const uint8_t *data, size_t datalen,
    const uint8_t *key, size_t key_len,
    uint8_t mac[SM3_HMAC_SIZE]);

#endif
