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

#ifndef _BENCHTIME_H_
#define _BENCHTIME_H_


// #define BENCHTIME

#ifdef BENCHTIME
#include <time.h>
#define TIME(code)      \
    do {                \
        clock_t s, e;   \
        s = clock();    \
        code;           \
        e = clock() - s;    \
        printf("%s --- running ---- %lfms\n", #code, (double)e/1000);\
    } while(0)
#else
#define TIME(code) code
#endif

#endif