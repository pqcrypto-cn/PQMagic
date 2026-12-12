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

#ifndef OWCPA_H
#define OWCPA_H

#include "params.h"

#define owcpa_keypair AIGIS_ENC_NAMESPACE(owcpa_keypair)
void owcpa_keypair(
    unsigned char *pk, 
    unsigned char *sk,
    const unsigned char *coins);

#define owcpa_enc AIGIS_ENC_NAMESPACE(owcpa_enc)
void owcpa_enc(unsigned char *c,
               const unsigned char *m,
               const unsigned char *pk,
               const unsigned char *coins);

#define owcpa_dec AIGIS_ENC_NAMESPACE(owcpa_dec)
void owcpa_dec(unsigned char *m,
               const unsigned char *c,
               const unsigned char *sk);

#endif
