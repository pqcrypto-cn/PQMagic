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

#ifndef PQMAGIC_CLI_H
#define PQMAGIC_CLI_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define CLI_PATH_MAX 4096
#define CLI_MAX_TESTS 512
#define CLI_CHECK(condition, ...) do { if (!(condition)) return cli_fail(__VA_ARGS__); } while (0)

typedef unsigned char Byte;
typedef struct { Byte *data; size_t size; } Bytes;
typedef struct {
    const char *operation;
    size_t iterations;
    double microseconds, cycles; /* cycles is negative when unavailable. */
} Measurement;
typedef struct {
    const char *family, *parameter, *fixture_name;
    size_t public_bytes, secret_bytes, output_bytes, shared_bytes;
    int (*keypair)(Byte *, Byte *);
    int (*encapsulate)(Byte *, Byte *, Byte *);
    int (*decapsulate)(Byte *, Byte *, Byte *);
    int (*sign)(Byte *, size_t *, Byte *, size_t, Byte *);
    int (*verify)(Byte *, size_t, Byte *, size_t, Byte *);
    int (*verify_core)(Byte *, size_t, Byte *, size_t, Byte *);
    int (*seeded_keypair)(Byte *, Byte *, Byte *);
    int (*seeded_encapsulate)(Byte *, Byte *, Byte *, Byte *);
    int (*seeded_sign)(Byte *, size_t *, Byte *, size_t, Byte *, Byte *);
    int (*sign_ctx)(Byte *, size_t *, const Byte *, size_t, const Byte *, size_t, const Byte *);
    int (*verify_ctx)(const Byte *, size_t, const Byte *, size_t, const Byte *, size_t, const Byte *);
    int (*sign_message)(Byte *, unsigned long long *, const Byte *, unsigned long long, const Byte *, size_t, const Byte *);
    int (*open_message)(Byte *, unsigned long long *, const Byte *, unsigned long long, const Byte *, size_t, const Byte *);
    void (*ake_keypair)(Byte *, Byte *, Byte *, Byte *);
    void (*ake_init)(Byte *, Byte *, const Byte *, const Byte *);
    void (*ake_response)(Byte *, Byte *, const Byte *, const Byte *, const Byte *, const Byte *, const Byte *);
    void (*ake_derive)(Byte *, const Byte *, const Byte *, const Byte *, const Byte *, const Byte *, const Byte *);
    size_t message1_bytes, message2_bytes, state_bytes;
} Algorithm;

typedef enum { TEST_NATIVE, TEST_NGCC, TEST_SAVED, TEST_INTEGRITY } TestType;
typedef struct {
    const char *id, *family, *parameter, *kind;
    TestType type;
    int (*entry)(void);
    const char *fixture;
    const Algorithm *algorithm;
} TestCase;
Algorithm *cli_algorithms(size_t *count);
const TestCase *cli_native_tests(size_t *count);
extern char cli_error[4096];
extern char cli_vectors[CLI_PATH_MAX];
int cli_fail(const char *format, ...);
/* Scratch allocations are released after each test/benchmark, including failures. */
void *cli_alloc(size_t size);
void cli_release(void);
char *cli_string(const char *text);
double cli_time(void);
extern const char cli_cycle_source[];
/* Returns nonzero when a counter reading is available. */
int cli_read_cycles(uint64_t *cycles);
int cli_read_file(const char *path, Bytes *contents);
int cli_path(char *out, const char *base, const char *relative);
const char *pqmagic_vector_file(const char *relative);
int cli_run_test(const TestCase *test);
int cli_run_ngcc(int (*entry)(void), const char *relative);
/* A nonzero iteration count selects fixed-count mode; otherwise time each operation for seconds. */
int cli_benchmark(const Algorithm *algorithm, size_t iterations, double seconds, Measurement rows[4], size_t *count);
int cli_verify_fixture(const char *relative);
int cli_check_saved(const Algorithm *algorithm);
int cli_add_saved_tests(TestCase *tests, size_t *count, const Algorithm *algorithms, size_t algorithm_count);
int cli_check_integrity(void);

#endif
