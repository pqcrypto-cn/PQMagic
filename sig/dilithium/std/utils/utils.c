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

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include "utils.h"

void print_poly(FILE *fp, poly *p) {
    if(!fp) {
        fp = stdout;
    }
    for(int i = 0; i < N; i++) {
        fprintf(fp, "0x%x, ", p->coeffs[i]);
    }
    fprintf(fp, "\n");
}

void print_polyvecl(FILE *fp, polyvecl *pvec) {
    if(!fp) {
        fp = stdout;
    }
	for(int i = 0; i < L; i++) {
		fprintf(fp, "vec %d: ", i);
        print_poly(fp, &(pvec->vec[i]));
	}
}

void print_polyveck(FILE *fp, polyveck *pvec) {
    if(!fp) {
        fp = stdout;
    }
	for(int i = 0; i < K; i++) {
		fprintf(fp, "vec %d: ", i);
        print_poly(fp, &(pvec->vec[i]));
	}
}