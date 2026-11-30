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
typedef struct { const char *operation; double microseconds; } Measurement;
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

typedef enum { TEST_NATIVE, TEST_NGCC, TEST_SAVED, TEST_INTEGRITY, TEST_CONTEXT } TestType;
typedef struct {
    const char *id, *family, *parameter, *kind;
    TestType type;
    int (*entry)(void);
    const char *fixture;
    const Algorithm *algorithm;
} TestCase;
typedef struct {
    const char *variant, *seed, *randomness, *message, *public_hash, *secret_hash, *signature_hash;
    size_t signature_bytes;
} Baseline;

Algorithm *cli_algorithms(size_t *count);
const TestCase *cli_native_tests(size_t *count);
extern const Baseline cli_baselines[];
extern const size_t cli_baseline_count;
extern char cli_error[4096];
extern char cli_vectors[CLI_PATH_MAX];
int cli_fail(const char *format, ...);
/* Scratch allocations are released after each test/benchmark, including failures. */
void *cli_alloc(size_t size);
void cli_release(void);
char *cli_string(const char *text);
double cli_time(void);
int cli_read_file(const char *path, Bytes *contents);
int cli_path(char *out, const char *base, const char *relative);
const char *pqmagic_vector_file(const char *relative);
int cli_run_test(const TestCase *test);
int cli_run_ngcc(int (*entry)(void), const char *relative);
int cli_benchmark(const Algorithm *algorithm, size_t iterations, Measurement rows[4], size_t *count);
int cli_verify_fixture(const char *relative);
int cli_check_saved(const Algorithm *algorithm);
int cli_check_context(const Algorithm *algorithm);
int cli_add_saved_tests(TestCase *tests, size_t *count, const Algorithm *algorithms, size_t algorithm_count);
int cli_check_integrity(void);

#endif
