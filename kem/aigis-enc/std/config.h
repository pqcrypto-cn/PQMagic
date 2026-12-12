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

#ifndef CONFIG_H
#define CONFIG_H

#ifndef AIGIS_ENC_MODE
#define AIGIS_ENC_MODE 2
#endif

#define PARAMS AIGIS_ENC_MODE

#if (PARAMS == 1)
#define CRYPTO_ALGNAME "Aigis-enc-1"
#define AIGIS_ENC_NAMESPACE(s) pqmagic_aigis_enc_1_std_##s
#elif (PARAMS == 2)
#define CRYPTO_ALGNAME "Aigis-enc-2"
#define AIGIS_ENC_NAMESPACE(s) pqmagic_aigis_enc_2_std_##s
#elif (PARAMS == 3)
#define CRYPTO_ALGNAME "Aigis-enc-3"
#define AIGIS_ENC_NAMESPACE(s) pqmagic_aigis_enc_3_std_##s
#elif (PARAMS == 4)
#define CRYPTO_ALGNAME "Aigis-enc-4"
#define AIGIS_ENC_NAMESPACE(s) pqmagic_aigis_enc_4_std_##s
#else
#error "PARAMS must be in {1,2,3,4}"
#endif

#endif
