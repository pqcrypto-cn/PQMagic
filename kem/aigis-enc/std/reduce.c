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

#include "reduce.h"
#include "params.h"


//reduce from [-2^15 *PARAM_Q,2^15*PARAM_Q] to (-PARAM_Q,PARAM_Q) 
//In our application, the output is ensured 
//to be [-7441,7441]
int16_t montgomery_reduce(int32_t a)
{
	int16_t t;
	t = (int16_t)a*QINV;
	t = (a - (int32_t)t*PARAM_Q) >> 16;
	return t;
}
//reduce from [-61568,61568] to (-PARAM_Q,PARAM_Q)
//61568> 2^15 > 4*PARAM_Q
int16_t barrett_reduce(int16_t a)
{
  int16_t u;
  u = (a + (1<<12)) >> 13;
  u *= PARAM_Q;
  a -= u;
  return a;
}
//conditinonal add PARAM_Q
//reduce from [-PARAM_Q,PARAM_Q) to [0,PARAM_Q)
int16_t caddq (int16_t x)
{
	int16_t r;
	r = x + ((x >> 15)& PARAM_Q);
	return r;
}
//reduce from [-2*PARAM_Q,PARAM_Q) to [0,PARAM_Q)
int16_t caddq2(int16_t x)
{
	int16_t r;
	r = x + ((x >> 15)& PARAM_Q);
	r = r + ((r >> 15)& PARAM_Q);
	return r;
}
