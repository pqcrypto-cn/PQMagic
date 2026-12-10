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

#ifndef PQMAGIC_SIGN_CONTEXT_H
#define PQMAGIC_SIGN_CONTEXT_H

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* The caller owns the encoded buffer. Check lengths before reading inputs. */
static int pqmagic_encode_sign_context(uint8_t **encoded, size_t *encoded_len,
        const uint8_t *message, size_t message_len,
        const uint8_t *context, size_t context_len)
{
    uint8_t *buffer;
    if (context_len > 255 || (context_len != 0 && context == NULL) ||
        (message_len != 0 && message == NULL) ||
        message_len > SIZE_MAX - 2 - context_len) return -1;
    buffer = malloc(2 + context_len + message_len);
    if (buffer == NULL) return -1;
    buffer[0] = 0;
    buffer[1] = (uint8_t)context_len;
    if (context_len != 0) memcpy(buffer + 2, context, context_len);
    if (message_len != 0) memcpy(buffer + 2 + context_len, message, message_len);
    *encoded = buffer;
    *encoded_len = 2 + context_len + message_len;
    return 0;
}

#endif
