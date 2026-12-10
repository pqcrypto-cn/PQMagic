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

#include "cli.h"
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <limits.h>
#ifdef _WIN32
#include <windows.h>
#include <direct.h>
#include <io.h>
#define getcwd _getcwd
#define chdir _chdir
#define rmdir _rmdir
#else
#include <unistd.h>
#include <dirent.h>
#include <sys/stat.h>
#endif

char cli_error[4096];
char cli_vectors[CLI_PATH_MAX] = PQMAGIC_DEFAULT_VECTORS;
typedef struct Allocation { void *pointer; struct Allocation *next; } Allocation;
static Allocation *allocations;

int cli_fail(const char *format, ...)
{
    va_list args;
    va_start(args, format);
    vsnprintf(cli_error, sizeof(cli_error), format, args);
    va_end(args);
    return -1;
}

void *cli_alloc(size_t size)
{
    Allocation *item = malloc(sizeof(*item));
    void *pointer = calloc(size ? size : 1, 1);
    if (item == NULL || pointer == NULL) {
        free(item); free(pointer);
        fputs("Error: out of memory\n", stderr);
        exit(2);
    }
    item->pointer = pointer;
    item->next = allocations;
    allocations = item;
    return pointer;
}

void cli_release(void)
{
    while (allocations != NULL) {
        Allocation *next = allocations->next;
        free(allocations->pointer);
        free(allocations);
        allocations = next;
    }
}

char *cli_string(const char *text)
{
    char *copy = cli_alloc(strlen(text) + 1);
    strcpy(copy, text);
    return copy;
}

double cli_time(void)
{
#ifdef _WIN32
    LARGE_INTEGER now, frequency;
    QueryPerformanceCounter(&now);
    QueryPerformanceFrequency(&frequency);
    return (double)now.QuadPart / (double)frequency.QuadPart;
#else
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (double)now.tv_sec + (double)now.tv_nsec / 1e9;
#endif
}

int cli_path(char *out, const char *base, const char *relative)
{
    int count = snprintf(out, CLI_PATH_MAX, "%s/%s", base, relative);
    CLI_CHECK(count >= 0 && count < CLI_PATH_MAX, "path too long");
    return 0;
}

const char *pqmagic_vector_file(const char *relative)
{
    static char path[CLI_PATH_MAX];
    if (cli_path(path, cli_vectors, relative) != 0) return "";
    return path;
}

int cli_read_file(const char *path, Bytes *contents)
{
    FILE *file = fopen(path, "rb");
    long length;
    size_t count;
    CLI_CHECK(file != NULL, "cannot read %s", path);
    if (fseek(file, 0, SEEK_END) != 0 || (length = ftell(file)) < 0 ||
        fseek(file, 0, SEEK_SET) != 0 || (unsigned long long)length >= SIZE_MAX) {
        fclose(file);
        return cli_fail("cannot determine size of %s", path);
    }
    contents->data = cli_alloc((size_t)length + 1);
    contents->size = (size_t)length;
    count = fread(contents->data, 1, contents->size, file);
    fclose(file);
    CLI_CHECK(count == contents->size, "cannot read %s", path);
    return 0;
}

#ifdef PQMAGIC_CLI_KAT
/* Generators create only an output subdirectory and regular files. */
static int remove_generator_directory(const char *path)
{
#ifdef _WIN32
    WIN32_FIND_DATAA item;
    char pattern[CLI_PATH_MAX], child[CLI_PATH_MAX];
    HANDLE search;
    if (cli_path(pattern, path, "*") != 0) return -1;
    search = FindFirstFileA(pattern, &item);
    if (search != INVALID_HANDLE_VALUE) {
        do {
            if (!strcmp(item.cFileName, ".") || !strcmp(item.cFileName, "..")) continue;
            if (cli_path(child, path, item.cFileName) != 0) { FindClose(search); return -1; }
            if (item.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) remove_generator_directory(child);
            else remove(child);
        } while (FindNextFileA(search, &item));
        FindClose(search);
    }
#else
    DIR *directory = opendir(path);
    struct dirent *entry;
    char child[CLI_PATH_MAX];
    struct stat info;
    if (directory != NULL) {
        while ((entry = readdir(directory)) != NULL) {
            if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
            if (cli_path(child, path, entry->d_name) != 0) { closedir(directory); return -1; }
            if (lstat(child, &info) == 0 && S_ISDIR(info.st_mode)) remove_generator_directory(child);
            else remove(child);
        }
        closedir(directory);
    }
#endif
    return rmdir(path);
}

static void normalize_newlines(Bytes *text)
{
    size_t read, write = 0;
    for (read = 0; read < text->size; ++read)
        if (text->data[read] != '\r' || read + 1 == text->size || text->data[read + 1] != '\n')
            text->data[write++] = text->data[read];
    text->size = write;
}

int cli_run_ngcc(int (*entry)(void), const char *relative)
{
    char original_directory[CLI_PATH_MAX], temporary[CLI_PATH_MAX], expected_path[CLI_PATH_MAX];
    char generated_path[CLI_PATH_MAX], fixture[CLI_PATH_MAX];
    const char *name = strrchr(relative, '/');
    Bytes expected, generated;
    int status;
    CLI_CHECK(cli_path(fixture, "ngcc", relative) == 0, "%s", "invalid fixture path");
    if (cli_verify_fixture(fixture) != 0 || cli_path(expected_path, cli_vectors, fixture) != 0 ||
        cli_read_file(expected_path, &expected) != 0) return -1;
    CLI_CHECK(getcwd(original_directory, sizeof(original_directory)) != NULL, "cannot get working directory");
#ifdef _WIN32
    {
        char base[CLI_PATH_MAX];
        CLI_CHECK(GetTempPathA(sizeof(base), base) != 0 &&
                  GetTempFileNameA(base, "pqm", 0, temporary) != 0, "cannot create KAT directory");
        DeleteFileA(temporary);
        CLI_CHECK(CreateDirectoryA(temporary, NULL), "cannot create KAT directory");
    }
#else
    {
        const char *base = getenv("TMPDIR");
        if (base == NULL) base = "/tmp";
        if (cli_path(temporary, base, "pqmagic-kat-XXXXXX") != 0) return -1;
        CLI_CHECK(mkdtemp(temporary) != NULL, "cannot create KAT directory");
    }
#endif
    if (chdir(temporary) != 0) { remove_generator_directory(temporary); return cli_fail("cannot enter KAT directory"); }
    status = entry();
    if (status != 0) cli_fail("KAT generator failed");
    if (status == 0) {
        status = cli_path(generated_path, "output", name ? name + 1 : relative);
        if (status == 0) status = cli_read_file(generated_path, &generated);
        if (status == 0) {
            normalize_newlines(&expected); normalize_newlines(&generated);
            if (expected.size != generated.size || memcmp(expected.data, generated.data, expected.size))
                status = cli_fail("NGCC KAT mismatch: %s", relative);
        }
    }
    if (chdir(original_directory) != 0) return cli_fail("cannot restore working directory");
    if (remove_generator_directory(temporary) != 0 && status == 0)
        return cli_fail("cannot remove KAT working directory");
    return status;
}
#endif

int cli_run_test(const TestCase *test)
{
#ifdef PQMAGIC_CLI_KAT
    if (test->type == TEST_INTEGRITY) return cli_check_integrity();
    if (test->type == TEST_SAVED) return cli_check_saved(test->algorithm);
    if (test->type == TEST_NGCC) return cli_run_ngcc(test->entry, test->fixture);
    if (test->fixture && cli_verify_fixture(test->fixture) != 0) return -1;
#endif
    CLI_CHECK(test->entry != NULL && test->entry() == 0, "test returned a failure status");
    return 0;
}

int cli_benchmark(const Algorithm *a, size_t iterations, double seconds, Measurement rows[4], size_t *count)
{
    Byte *pk = cli_alloc(a->public_bytes), *sk = cli_alloc(a->secret_bytes);
    Byte *out = cli_alloc(a->output_bytes), *secret = cli_alloc(a->shared_bytes);
    Byte *recovered = cli_alloc(a->shared_bytes);
    Byte message[32];
    size_t length = a->output_bytes, operation, iteration;
    const char *names[] = {"keygen", "encaps", "decaps"};
    Byte *pkj = NULL, *skj = NULL, *m1 = NULL, *m2 = NULL, *state = NULL, *idi = NULL, *idj = NULL;
    memset(message, 0x42, sizeof(message));
    *count = a->ake_keypair ? 4 : 3;
    if (a->ake_keypair) {
        pkj = cli_alloc(a->public_bytes); skj = cli_alloc(a->secret_bytes);
        m1 = cli_alloc(a->message1_bytes); m2 = cli_alloc(a->message2_bytes); state = cli_alloc(a->state_bytes);
        idi = cli_alloc(a->shared_bytes); idj = cli_alloc(a->shared_bytes);
        memset(idi, 1, a->shared_bytes); memset(idj, 2, a->shared_bytes);
    }
    for (operation = 0; operation < *count; ++operation) {
        double start = 0, elapsed;
        uint64_t cycle_start = 0, cycle_end;
        size_t completed = 0, batch_size = 1;
        int status = 0, warmup = 1, have_cycles = 0;
        for (;;) {
            double batch_start = cli_time(), now;
            for (iteration = 0; iteration < batch_size; ++iteration) {
                if (a->ake_keypair) {
                    if (operation == 0) a->ake_keypair(pk, sk, pkj, skj);
                    if (operation == 1) a->ake_init(m1, state, sk, pkj);
                    if (operation == 2) a->ake_response(m2, recovered, idi, idj, skj, pk, m1);
                    if (operation == 3) a->ake_derive(secret, idi, idj, sk, pkj, state, m2);
                } else if (operation == 0) status = a->keypair(pk, sk);
                else if (a->encapsulate) status = operation == 1 ? a->encapsulate(out, secret, pk) : a->decapsulate(recovered, out, sk);
                else status = operation == 1 ? a->sign(out, &length, message, sizeof(message), sk) : a->verify(out, length, message, sizeof(message), pk);
                CLI_CHECK(status == 0, "benchmark operation failed");
                CLI_CHECK(a->encapsulate || a->ake_keypair || length <= a->output_bytes, "invalid signature length");
            }
            now = cli_time();
            if (warmup) {
                /* Exclude the first operation from both elapsed time and count. */
                warmup = 0;
                have_cycles = cli_read_cycles(&cycle_start);
                start = cli_time();
                continue;
            }
            completed += batch_size;
            elapsed = now - start;
            if (iterations) {
                if (completed >= iterations) break;
                batch_size = iterations - completed;
                if (batch_size > 1024) batch_size = 1024;
            } else {
                if (elapsed >= seconds) break;
                /* Amortize clock reads for fast operations; keep slow ones unbatched. */
                if (now - batch_start < 0.001 && batch_size < 1024) batch_size *= 2;
            }
        }
        rows[operation].iterations = completed;
        rows[operation].microseconds = elapsed * 1e6 / completed;
        rows[operation].cycles = -1;
        if (have_cycles && cli_read_cycles(&cycle_end) && cycle_end > cycle_start)
            rows[operation].cycles = (double)(cycle_end - cycle_start) / completed;
        if (a->ake_keypair) {
            const char *ake_names[] = {"keygen-pair", "init", "response", "derive"};
            rows[operation].operation = ake_names[operation];
        } else rows[operation].operation = !a->encapsulate && operation ? (operation == 1 ? "sign" : "verify") : names[operation];
    }
    CLI_CHECK((!a->encapsulate && !a->ake_keypair) || !memcmp(secret, recovered, a->shared_bytes), "shared secrets differ");
    return 0;
}
