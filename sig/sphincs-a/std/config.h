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

#define CONCAT(a, b) a##_##b
#define XCONCAT(a, b) CONCAT(a, b) 
#define XCONCAT3(a, b, c) XCONCAT(XCONCAT(a, b), c) 
#define XCONCAT5(a, b, c, d, e) XCONCAT3(XCONCAT(a, b), XCONCAT(c, d), e) 

#define SPX_NAMESPACE(s) XCONCAT5(pqmagic_sphincs_a, SPHINCS_A_HASH_MODE_NAMESPACE, THASH, std, s)

#endif
