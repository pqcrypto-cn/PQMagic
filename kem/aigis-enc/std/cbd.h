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

#ifndef CBD_H
#define CBD_H

#include <stdint.h>
#include "poly.h"

#define cbd_etas AIGIS_ENC_NAMESPACE(cbd_etas)
void cbd_etas(poly  *r, const uint8_t *buf);

#define cbd_etae AIGIS_ENC_NAMESPACE(cbd_etae)
void cbd_etae(poly  *r, const uint8_t *buf);
#endif
