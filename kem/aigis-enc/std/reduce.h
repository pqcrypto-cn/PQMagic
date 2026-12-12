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

#ifndef REDUCE_H
#define REDUCE_H

#include <stdint.h>
#include "params.h"

#define amodq AIGIS_ENC_NAMESPACE(amodq)
int16_t amodq(int16_t x);

#define montgomery_reduce AIGIS_ENC_NAMESPACE(montgomery_reduce)
int16_t montgomery_reduce(int32_t a);

#define barrett_reduce AIGIS_ENC_NAMESPACE(barrett_reduce)
int16_t barrett_reduce(int16_t a);

#define caddq AIGIS_ENC_NAMESPACE(caddq)
//reduce from [-PARAM_Q,PARAM_Q) to [0,PARAM_Q)
int16_t caddq (int16_t x);
#define caddq2 AIGIS_ENC_NAMESPACE(caddq2)
//reduce from [-2*PARAM_Q,PARAM_Q) to [0,PARAM_Q)
int16_t caddq2(int16_t x);

#endif
