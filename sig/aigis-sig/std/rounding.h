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

#ifndef ROUNDING_H
#define ROUNDING_H

#include <stdint.h>
#include "params.h"
#include "reduce.h"

#define power2round AIGIS_SIG_NAMESPACE(power2round)
uint32_t power2round(const uint32_t a, uint32_t *a0);
#define decompose AIGIS_SIG_NAMESPACE(decompose)
uint32_t decompose(uint32_t a, uint32_t *a0);
#define make_hint AIGIS_SIG_NAMESPACE(make_hint)
unsigned int make_hint(const uint32_t a, const uint32_t b); 
#define use_hint AIGIS_SIG_NAMESPACE(use_hint)
uint32_t use_hint(const uint32_t a, const unsigned int hint);

#endif
