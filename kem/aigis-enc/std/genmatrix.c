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

#include <string.h>
#include "genmatrix.h"
#include "polyvec.h"
#include "hashkdf.h"


/*
Generate entry a_{i,j} of matrix A as Parse(SHAKE128(seed|i|j))
*/
void genmatrix(polyvec *a, const uint8_t *seed, int transposed)
{
	int i, j;
	uint8_t extseed[SEED_BYTES + 2];

	for (i = 0; i < SEED_BYTES; i++)
		extseed[i] = seed[i];

	for (i = 0; i < PARAM_K; i++)
		for (j = 0; j < PARAM_K; j++)
		{
			if (transposed)
			{
				extseed[SEED_BYTES] = j;
				extseed[SEED_BYTES + 1] = i;
			}
			else
			{
				extseed[SEED_BYTES] = i;
				extseed[SEED_BYTES + 1] = j;
			}
			poly_uniform_seed(&a[i].vec[j], extseed, SEED_BYTES + 2);
		}
}
