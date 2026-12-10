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
#include <ctype.h>
#include <errno.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#ifdef _WIN32
#include <io.h>
#include <direct.h>
#include <windows.h>
#define dup _dup
#define dup2 _dup2
#define close _close
#define fileno _fileno
#define getcwd _getcwd
#else
#include <unistd.h>
#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif
#endif

typedef struct {
    char algorithm[128], parameter[128];
    const char *kind, *test_case;
    size_t iterations;
    double duration;
    int list, duration_set;
} Options;
typedef struct { const char *family, *parameter; } Name;

static int normalize(char out[128], const char *text)
{
    size_t used = 0;
    for (; *text; ++text) {
        unsigned char c = (unsigned char)*text;
        size_t length = c == '+' ? 5 : 1;
        CLI_CHECK(used + length < 128, "algorithm or parameter name too long");
        if (c == '+') { memcpy(out + used, "-plus", length); used += length; }
        else out[used++] = c == '_' ? '-' : (char)tolower(c);
    }
    out[used] = '\0';
    return 0;
}

static void help(void)
{
#ifdef PQMAGIC_CLI_test
    puts("Usage: pqmagic_test [--alg NAME] [--param NAME] [--kind TYPE]\n"
         "  --list          List enabled algorithms and parameters\n"
         "  --kind TYPE     all | kat | correctness\n"
         "  --vectors DIR   Test-vector directory");
#else
    puts("Usage: pqmagic_bench [--alg NAME] [--param NAME] [--duration SECONDS | --iterations N]\n"
         "  --list          List enabled algorithms and parameters\n"
         "  --duration SEC  Seconds per operation (default: 3; decimals allowed)\n"
         "  --iterations N  Use a fixed operation count instead");
#endif
    puts("  --help          Show this help");
}

static int parse(int argc, char **argv, Options *options)
{
    int i;
    strcpy(options->algorithm, "all");
    options->kind = "all";
    options->duration = 3.0;
    for (i = 1; i < argc; ++i) {
        const char *flag = argv[i], *value;
        if (!strcmp(flag, "--list")) { options->list = 1; continue; }
        CLI_CHECK(i + 1 < argc, "missing value for %s", flag);
        value = argv[++i];
        if (!strcmp(flag, "--alg")) { if (normalize(options->algorithm, value)) return -1; }
        else if (!strcmp(flag, "--param")) { if (normalize(options->parameter, value)) return -1; }
#ifdef PQMAGIC_CLI_test
        else if (!strcmp(flag, "--kind")) {
            CLI_CHECK(!strcmp(value, "all") || !strcmp(value, "kat") || !strcmp(value, "correctness"),
                      "unknown test kind: %s", value);
            options->kind = value;
        } else if (!strcmp(flag, "--case")) options->test_case = value;
        else if (!strcmp(flag, "--vectors")) {
            char current[CLI_PATH_MAX];
#ifdef _WIN32
            if (_fullpath(cli_vectors, value, sizeof(cli_vectors)) == NULL) return cli_fail("invalid vector directory");
#else
            if (value[0] == '/') {
                CLI_CHECK(strlen(value) < sizeof(cli_vectors), "vector path too long");
                strcpy(cli_vectors, value);
            } else {
                CLI_CHECK(getcwd(current, sizeof(current)) != NULL, "cannot get working directory");
                if (cli_path(cli_vectors, current, value)) return -1;
            }
#endif
        }
#else
        else if (!strcmp(flag, "--iterations")) {
            char *end;
            unsigned long count;
            CLI_CHECK(!options->duration_set, "--duration and --iterations cannot be combined");
            CLI_CHECK(*value && strspn(value, "0123456789") == strlen(value), "iterations must be a positive integer");
            errno = 0;
            count = strtoul(value, &end, 10);
            CLI_CHECK(!errno && !*end && count > 0 && count <= 1000000, "iterations must be between 1 and 1000000");
            options->iterations = (size_t)count;
        } else if (!strcmp(flag, "--duration")) {
            char *end;
            double seconds;
            CLI_CHECK(!options->iterations, "--duration and --iterations cannot be combined");
            errno = 0;
            seconds = strtod(value, &end);
            CLI_CHECK(!errno && end != value && !*end && isfinite(seconds) && seconds > 0,
                      "duration must be a positive finite number of seconds");
            options->duration = seconds;
            options->duration_set = 1;
        }
#endif
        else return cli_fail("unknown option: %s", flag);
    }
    return 0;
}

static int matches(const Options *options, const char *family, const char *parameter)
{
    return (!strcmp(options->algorithm, "all") || !strcmp(options->algorithm, family)) &&
           (!*options->parameter || !strcmp(options->parameter, parameter));
}

static int add_name(Name names[CLI_MAX_TESTS], size_t *count, const char *family, const char *parameter)
{
    size_t i, position;
    for (i = 0; i < *count; ++i)
        if (!strcmp(names[i].family, family) && !strcmp(names[i].parameter, parameter)) return 0;
    CLI_CHECK(*count < CLI_MAX_TESTS, "too many parameters");
    position = *count;
    while (position && strcmp(names[position - 1].family, family) > 0) {
        names[position] = names[position - 1]; --position;
    }
    names[position].family = family;
    names[position].parameter = parameter;
    ++*count;
    return 0;
}

static int print_list(const Name *names, size_t count, const Options *options)
{
    size_t i, column = 18, printed = 0;
    const char *family = NULL;
    int all = !strcmp(options->algorithm, "all");
    if (all) printf("%-18sPARAMETERS\n", "ALGORITHM");
    for (i = 0; i < count; ++i) {
        if (!all && strcmp(names[i].family, options->algorithm)) continue;
        if (family == NULL || strcmp(family, names[i].family)) {
            if (all && family) putchar('\n');
            family = names[i].family;
            if (all) printf("%-18s", family);
            else printf("%s parameters\n", family);
            column = 18;
        } else if (all) {
            putchar(','); ++column;
            if (column + 1 + strlen(names[i].parameter) > 96) { printf("\n%-18s", ""); column = 18; }
            else { putchar(' '); ++column; }
        }
        if (all) { fputs(names[i].parameter, stdout); column += strlen(names[i].parameter); }
        else printf("  %s\n", names[i].parameter);
        ++printed;
    }
    if (all) putchar('\n');
    CLI_CHECK(printed, "unknown algorithm: %s", options->algorithm);
    return 0;
}

#ifdef PQMAGIC_CLI_test
static int run_captured(const TestCase *test)
{
    FILE *capture;
    int saved_out = -1, saved_error = -1, status = -1;
    char diagnostic[4097], line[4096];
    size_t length = 0;
    int reported_failure = 0;
    cli_error[0] = '\0';
    fflush(NULL);
    capture = tmpfile();
    CLI_CHECK(capture != NULL, "cannot capture test output");
    saved_out = dup(fileno(stdout)); saved_error = dup(fileno(stderr));
    if (saved_out < 0 || saved_error < 0 || dup2(fileno(capture), fileno(stdout)) < 0 || dup2(fileno(capture), fileno(stderr)) < 0)
        cli_fail("cannot redirect test output");
    else status = cli_run_test(test);
    fflush(NULL);
    if (saved_out >= 0) { dup2(saved_out, fileno(stdout)); close(saved_out); }
    if (saved_error >= 0) { dup2(saved_error, fileno(stderr)); close(saved_error); }
    rewind(capture);
    while (fgets(line, sizeof(line), capture) != NULL) {
        size_t copied = strlen(line);
        if (strstr(line, "[-]") || strstr(line, "[ERROR]")) reported_failure = 1;
        if (copied > sizeof(diagnostic) - 1 - length) copied = sizeof(diagnostic) - 1 - length;
        memcpy(diagnostic + length, line, copied);
        length += copied;
    }
    diagnostic[length] = '\0';
    fclose(capture);
    if (status == 0 && reported_failure) status = cli_fail("legacy test reported a failure");
    if (status != 0 && length) {
        size_t used = strlen(cli_error);
        snprintf(cli_error + used, sizeof(cli_error) - used, "\n%.*s", (int)length, diagnostic);
    }
    cli_release();
    return status;
}

static int test_main(const Options *options, Algorithm *enabled, size_t algorithm_count)
{
    TestCase cases[CLI_MAX_TESTS];
    Name names[CLI_MAX_TESTS];
    const TestCase *native;
    size_t count, name_count = 0, i, j, passed = 0, failed = 0, selected = 0;
    const char *kinds[] = {"correctness", "kat"};
    double start = cli_time();
    native = cli_native_tests(&count);
    CLI_CHECK(count <= CLI_MAX_TESTS, "too many tests");
    memcpy(cases, native, count * sizeof(*cases));
#ifdef PQMAGIC_CLI_KAT
    if (cli_add_saved_tests(cases, &count, enabled, algorithm_count)) return -1;
#else
    (void)enabled; (void)algorithm_count;
#endif
    for (i = 0; i < count; ++i) if (add_name(names, &name_count, cases[i].family, cases[i].parameter)) return -1;
    if (options->list) return print_list(names, name_count, options);
    if (options->test_case) {
        for (i = 0; i < count; ++i) if (!strcmp(cases[i].id, options->test_case)) {
            int status = run_captured(&cases[i]);
            printf("%s %s\n", status ? "FAIL" : "PASS", cases[i].id);
            if (status) fprintf(stderr, "%s\n", cli_error);
            return status ? 1 : 0;
        }
        return cli_fail("unknown test case: %s", options->test_case);
    }
    for (i = 0; i < count; ++i)
        if (matches(options, cases[i].family, cases[i].parameter) &&
            (!strcmp(options->kind, "all") || !strcmp(options->kind, cases[i].kind))) ++selected;
    CLI_CHECK(selected, "no matching tests; use --list");
    printf("PQMagic tests\n%-18s%-13s%-13sRESULT\n", "ALGORITHM", "CORRECT", "KAT");
    for (i = 0; i < name_count; ++i) {
        size_t totals[2] = {0}, successes[2] = {0}, family_failures = 0, family_total = 0;
        if (i && !strcmp(names[i].family, names[i - 1].family)) continue;
        for (j = 0; j < count; ++j) {
            size_t kind;
            if (strcmp(cases[j].family, names[i].family) || !matches(options, cases[j].family, cases[j].parameter) ||
                (strcmp(options->kind, "all") && strcmp(options->kind, cases[j].kind))) continue;
            for (kind = 0; kind < 2 && strcmp(kinds[kind], cases[j].kind); ++kind) {}
            CLI_CHECK(kind < 2, "unknown test category");
            ++totals[kind]; ++family_total;
            if (run_captured(&cases[j]) == 0) { ++successes[kind]; ++passed; }
            else { ++failed; ++family_failures; fprintf(stderr, "  %s: %s\n", cases[j].id, cli_error); }
        }
        if (!family_total) continue;
        printf("%-18s", names[i].family);
        for (j = 0; j < 2; ++j) {
            char cell[32];
            if (totals[j]) snprintf(cell, sizeof(cell), "%zu/%zu", successes[j], totals[j]);
            else strcpy(cell, "-");
            printf("%-13s", cell);
        }
        puts(family_failures ? "FAIL" : "PASS");
        fflush(stdout);
    }
    printf("\n%zu passed, %zu failed | %.2f s\n", passed, failed, cli_time() - start);
    return failed ? 1 : 0;
}
#else
static int bench_main(const Options *options, Algorithm *enabled, size_t count)
{
    Name names[CLI_MAX_TESTS];
    size_t name_count = 0, i, selected = 0, passed = 0, failed = 0;
    for (i = 0; i < count; ++i) {
        if (add_name(names, &name_count, enabled[i].family, enabled[i].parameter)) return -1;
        if (matches(options, enabled[i].family, enabled[i].parameter)) ++selected;
    }
    if (options->list) return print_list(names, name_count, options);
    CLI_CHECK(selected, "no matching algorithms; use --list");
    if (options->iterations) printf("PQMagic benchmark | %zu iterations/operation", options->iterations);
    else printf("PQMagic benchmark | %g s/operation", options->duration);
    printf(" | 32-byte messages | cycles: %s\n", cli_cycle_source);
    printf("%-18s%-27s%-14s%12s%14s%14s%16s\n", "ALGORITHM", "PARAMETER", "OPERATION", "ITERATIONS", "us/op", "ops/s", "cycles/op");
    for (i = 0; i < count; ++i) {
        Measurement rows[4];
        size_t row, rows_count;
        if (!matches(options, enabled[i].family, enabled[i].parameter)) continue;
        if (cli_benchmark(&enabled[i], options->iterations, options->duration, rows, &rows_count)) {
            fprintf(stderr, "FAIL %s %s: %s\n", enabled[i].family, enabled[i].parameter, cli_error); ++failed;
        } else {
            for (row = 0; row < rows_count; ++row) {
                char cycles[32];
                if (rows[row].cycles >= 0) snprintf(cycles, sizeof(cycles), "%.1f", rows[row].cycles);
                else strcpy(cycles, "N/A");
                printf("%-18s%-27s%-14s%12zu%14.3f%14.1f%16s\n", row ? "" : enabled[i].family,
                       row ? "" : enabled[i].parameter, rows[row].operation, rows[row].iterations, rows[row].microseconds,
                       rows[row].microseconds > 0 ? 1e6 / rows[row].microseconds : 0, cycles);
            }
            ++passed;
        }
        cli_release(); fflush(stdout);
    }
    printf("\n%zu parameter set%s completed, %zu failed\n", passed, passed == 1 ? "" : "s", failed);
    return failed ? 1 : 0;
}
#endif

static void locate_installed_vectors(void)
{
    char executable[CLI_PATH_MAX], directory[CLI_PATH_MAX], manifest[CLI_PATH_MAX], *last;
    struct stat info;
#ifdef _WIN32
    DWORD count = GetModuleFileNameA(NULL, executable, sizeof(executable));
    if (count == 0 || count >= sizeof(executable)) return;
    for (last = executable; *last; ++last) if (*last == '\\') *last = '/';
#elif defined(__APPLE__)
    uint32_t length = sizeof(executable);
    if (_NSGetExecutablePath(executable, &length) != 0) return;
#else
    ssize_t count = readlink("/proc/self/exe", executable, sizeof(executable) - 1);
    if (count <= 0) return;
    executable[count] = '\0';
#endif
    last = strrchr(executable, '/'); if (!last) return; *last = '\0';
    last = strrchr(executable, '/'); if (!last) return; *last = '\0';
    if (cli_path(directory, executable, "share/pqmagic/test_vectors") || cli_path(manifest, directory, "SHA256SUMS")) return;
    if (stat(manifest, &info) == 0 && (info.st_mode & S_IFREG)) strcpy(cli_vectors, directory);
}

int main(int argc, char **argv)
{
    Options options = {0};
    Algorithm *enabled;
    size_t count;
    int status;
    if (argc == 2 && (!strcmp(argv[1], "--help") || !strcmp(argv[1], "-h"))) { help(); return 0; }
    locate_installed_vectors();
    status = parse(argc, argv, &options);
    if (status == 0) {
        enabled = cli_algorithms(&count);
#ifdef PQMAGIC_CLI_test
        status = test_main(&options, enabled, count);
#else
        status = bench_main(&options, enabled, count);
#endif
    }
    cli_release();
    if (status < 0) { fprintf(stderr, "Error: %s\n", cli_error); return 2; }
    return status;
}
