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
#include <stdlib.h>
#include <string.h>
#include <openssl/sha.h>
#include <zlib.h>

void kat_set_randomness(const unsigned char *, size_t);
void kat_clear_randomness(void);
void pqcli_drbg_init(unsigned char *, const unsigned char *);
int pqcli_drbg_randombytes(unsigned char *, unsigned long long);

typedef struct { char *name, *value; } Field;
typedef struct { Field items[40]; size_t count; } Fields;
typedef struct { char path[256], digest[65]; } ManifestEntry;
#define KAT_FIXTURE_COUNT 125
static ManifestEntry manifest[KAT_FIXTURE_COUNT];
static size_t manifest_count;

static char *trim(char *text)
{
    char *end;
    while (isspace((unsigned char)*text)) ++text;
    end = text + strlen(text);
    while (end > text && isspace((unsigned char)end[-1])) --end;
    *end = '\0';
    return text;
}

static char *next_line(char **cursor)
{
    char *line = *cursor, *end;
    if (!line || !*line) return NULL;
    end = strchr(line, '\n');
    if (end) { *end = '\0'; *cursor = end + 1; }
    else *cursor = NULL;
    return trim(line);
}

static char *get_field(const Fields *fields, const char *name)
{
    size_t i;
    for (i = 0; i < fields->count; ++i)
        if (!strcmp(fields->items[i].name, name)) return fields->items[i].value;
    return NULL;
}

static int put_field(Fields *fields, char *name, char *value)
{
    CLI_CHECK(fields->count < 40 && get_field(fields, name) == NULL, "duplicate or excessive vector field: %s", name);
    fields->items[fields->count++] = (Field){name, value};
    return 0;
}

static int split_field(char *line, char **name, char **value)
{
    char *equal = strchr(line, '=');
    CLI_CHECK(equal != NULL, "missing field separator");
    *equal = '\0'; *name = trim(line); *value = trim(equal + 1);
    return 0;
}

static int number(const char *text, size_t *out)
{
    size_t value = 0;
    CLI_CHECK(text != NULL && *text, "missing numeric field");
    for (; *text; ++text) {
        CLI_CHECK(*text >= '0' && *text <= '9' && value <= (SIZE_MAX - (*text - '0')) / 10, "invalid numeric field");
        value = value * 10 + (*text - '0');
    }
    *out = value;
    return 0;
}

static int digit(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int hex(const char *text, Bytes *bytes)
{
    size_t i;
    CLI_CHECK(text != NULL, "missing hex field");
    bytes->size = strlen(text) / 2;
    CLI_CHECK(strlen(text) % 2 == 0, "odd-length hex field");
    bytes->data = cli_alloc(bytes->size);
    for (i = 0; i < bytes->size; ++i) {
        int high = digit(text[2*i]), low = digit(text[2*i + 1]);
        CLI_CHECK(high >= 0 && low >= 0, "invalid hex field");
        bytes->data[i] = (Byte)((high << 4) | low);
    }
    return 0;
}

static int equal_hex(const Byte *bytes, size_t size, const char *expected)
{
    size_t i;
    if (!expected || strlen(expected) != 2 * size) return 0;
    for (i = 0; i < size; ++i) {
        int high = digit(expected[2*i]), low = digit(expected[2*i + 1]);
        if (high < 0 || low < 0 || bytes[i] != (Byte)((high << 4) | low)) return 0;
    }
    return 1;
}

static void digest(const Byte *bytes, size_t size, char result[65])
{
    Byte hash[SHA256_DIGEST_LENGTH];
    size_t i;
    SHA256(bytes, size, hash);
    for (i = 0; i < sizeof(hash); ++i) snprintf(result + 2*i, 3, "%02x", hash[i]);
}

static int load_manifest(void)
{
    char path[CLI_PATH_MAX], *cursor, *line;
    Bytes text;
    size_t count = 0, i;
    if (manifest_count) return 0;
    if (cli_path(path, cli_vectors, "SHA256SUMS") || cli_read_file(path, &text)) return -1;
    cursor = (char *)text.data;
    while ((line = next_line(&cursor)) != NULL) {
        char *relative;
        if (!*line || *line == '#') continue;
        CLI_CHECK(strlen(line) > 66 && line[64] == ' ' && count < KAT_FIXTURE_COUNT, "invalid vector manifest");
        relative = trim(line + 64);
        CLI_CHECK(*relative != '/' && !strstr(relative, "..") && !strchr(relative, ':') &&
                  strlen(relative) < sizeof(manifest[count].path), "invalid vector path");
        for (i = 0; i < 64; ++i) CLI_CHECK(digit(line[i]) >= 0, "invalid manifest digest");
        for (i = 0; i < count; ++i) CLI_CHECK(strcmp(manifest[i].path, relative), "duplicate vector manifest entry");
        memcpy(manifest[count].digest, line, 64);
        strcpy(manifest[count].path, relative);
        ++count;
    }
    CLI_CHECK(count == KAT_FIXTURE_COUNT, "incomplete vector manifest");
    manifest_count = count;
    return 0;
}

int cli_verify_fixture(const char *relative)
{
    char path[CLI_PATH_MAX], hash[65];
    Bytes text;
    size_t i;
    if (load_manifest()) return -1;
    for (i = 0; i < manifest_count; ++i) if (!strcmp(manifest[i].path, relative)) break;
    CLI_CHECK(i != manifest_count, "unrecorded vector: %s", relative);
    if (cli_path(path, cli_vectors, relative) || cli_read_file(path, &text)) return -1;
    digest(text.data, text.size, hash);
    CLI_CHECK(!strcmp(hash, manifest[i].digest), "saved fixture changed: %s", relative);
    return 0;
}

int cli_check_integrity(void)
{
    size_t i;
    if (load_manifest()) return -1;
    for (i = 0; i < manifest_count; ++i) if (cli_verify_fixture(manifest[i].path)) return -1;
    return 0;
}

static int fixture(const char *relative, Bytes *text)
{
    char path[CLI_PATH_MAX];
    gzFile input;
    Byte *buffer = NULL;
    size_t size = 0, capacity = 0;
    int count, close_status;
    if (cli_verify_fixture(relative) || cli_path(path, cli_vectors, relative)) return -1;
    if (strlen(relative) < 3 || strcmp(relative + strlen(relative) - 3, ".gz")) return cli_read_file(path, text);
    input = gzopen(path, "rb");
    CLI_CHECK(input != NULL, "cannot decompress %s", relative);
    do {
        if (capacity - size < 16385) {
            Byte *grown;
            if (capacity > SIZE_MAX / 2) { free(buffer); gzclose(input); return cli_fail("vector too large"); }
            capacity = capacity ? 2 * capacity : 32768;
            grown = realloc(buffer, capacity);
            if (!grown) { free(buffer); gzclose(input); return cli_fail("out of memory decompressing vector"); }
            buffer = grown;
        }
        count = gzread(input, buffer + size, 16384);
        if (count > 0) size += (size_t)count;
    } while (count > 0);
    close_status = gzclose(input);
    if (count < 0 || close_status != Z_OK) { free(buffer); return cli_fail("invalid gzip fixture: %s", relative); }
    text->data = cli_alloc(size + 1); text->size = size;
    memcpy(text->data, buffer, size); free(buffer);
    return 0;
}

typedef struct { const Algorithm *algorithm; size_t index; } RecordContext;
typedef int (*RecordVisitor)(const Fields *, RecordContext *);

static int visit_record(const Fields *fields, RecordContext *context, RecordVisitor visitor)
{
    int status = visitor(fields, context);
    if (status) {
        char reason[4096];
        strcpy(reason, cli_error);
        return cli_fail("record %zu: %.3800s", context->index, reason);
    }
    ++context->index;
    return 0;
}

static int records(Bytes *text, int legacy, RecordContext *context, RecordVisitor visitor)
{
    char *cursor = (char *)text->data, *line;
    Fields fields = {0};
    while ((line = next_line(&cursor)) != NULL) {
        char *name, *value;
        if (*line == '#') continue;
        if (legacy && !strncmp(line, "NUM", 3)) {
            size_t count;
            if (split_field(line, &name, &value) || number(value, &count)) return -1;
            CLI_CHECK(count == 10, "expected 10 original vectors"); continue;
        }
        if ((!legacy && !*line) || (legacy && !strncmp(line, "TEST VEC ", 9))) {
            if (fields.count && visit_record(&fields, context, visitor)) return -1;
            fields.count = 0;
            if (legacy) {
                size_t index;
                if (number(line + 9, &index)) return -1;
                CLI_CHECK(index == context->index, "unexpected record number");
            }
            continue;
        }
        if (!*line) continue;
        if (split_field(line, &name, &value) || put_field(&fields, name, value)) return -1;
    }
    return fields.count ? visit_record(&fields, context, visitor) : 0;
}

static int legacy_record(const Fields *v, RecordContext *record)
{
    const Algorithm *a = record->algorithm;
    Byte *pk = cli_alloc(a->public_bytes), *sk = cli_alloc(a->secret_bytes), *out = cli_alloc(a->output_bytes);
    Bytes coins;
    if (hex(get_field(v, "keypair coins"), &coins)) return -1;
    CLI_CHECK(coins.size == (a->encapsulate ? 64 : 32), "invalid keygen coins");
    CLI_CHECK(a->seeded_keypair(pk, sk, coins.data) == 0, "keygen failed");
    CLI_CHECK(equal_hex(pk, a->public_bytes, get_field(v, "pk")), "public key mismatch");
    CLI_CHECK(equal_hex(sk, a->secret_bytes, get_field(v, "sk")), "secret key mismatch");
    if (a->encapsulate) {
        Byte *secret = cli_alloc(a->shared_bytes), *recovered = cli_alloc(a->shared_bytes);
        if (hex(get_field(v, "kem_enc coins"), &coins)) return -1;
        CLI_CHECK(coins.size == 32, "invalid encapsulation coins");
        CLI_CHECK(a->seeded_encapsulate(out, secret, pk, coins.data) == 0, "encapsulation failed");
        CLI_CHECK(equal_hex(out, a->output_bytes, get_field(v, "ct")) &&
                  equal_hex(secret, a->shared_bytes, get_field(v, "ss")), "encapsulation mismatch");
        CLI_CHECK(a->decapsulate(recovered, out, sk) == 0 && !memcmp(secret, recovered, a->shared_bytes), "decapsulation mismatch");
    } else {
        Bytes context, message;
        Byte *encoded;
        size_t context_len, message_len, length = a->output_bytes;
        if (hex(get_field(v, "ctx"), &context) || hex(get_field(v, "m"), &message) ||
            number(get_field(v, "ctx_len"), &context_len) || number(get_field(v, "mlen"), &message_len)) return -1;
        CLI_CHECK(context_len == context.size && context_len <= 255 && message_len == message.size, "invalid message/context length");
        encoded = cli_alloc(2 + context_len + message_len);
        encoded[1] = (Byte)context_len;
        memcpy(encoded + 2, context.data, context_len); memcpy(encoded + 2 + context_len, message.data, message_len);
        coins.data = NULL;
        if (strcmp(a->family, "aigis-sig")) {
            if (hex(get_field(v, "sign coins"), &coins)) return -1;
            CLI_CHECK(coins.size == (!strcmp(a->family, "ml-dsa") ? 32 : 64), "invalid signing coins");
        }
        CLI_CHECK(a->seeded_sign(out, &length, encoded, 2 + context_len + message_len, coins.data, sk) == 0, "signing failed");
        CLI_CHECK(length <= a->output_bytes && equal_hex(out, length, get_field(v, "sig")), "signature mismatch");
        CLI_CHECK(a->verify_core(out, length, encoded, 2 + context_len + message_len, pk) == 0, "verification failed");
    }
    return 0;
}

static int pqmagic_record(const Fields *v, RecordContext *record)
{
    const Algorithm *a = record->algorithm;
    Bytes seed, randomness, message;
    Byte *pk = cli_alloc(a->public_bytes), *sk = cli_alloc(a->secret_bytes);
    Byte *signature = cli_alloc(a->output_bytes), hash[SHA256_DIGEST_LENGTH];
    size_t index, expected_length, length = a->output_bytes;
    if (number(get_field(v, "count"), &index) || number(get_field(v, "sig_len"), &expected_length) ||
        hex(get_field(v, "seed"), &seed) || hex(get_field(v, "randomness"), &randomness) ||
        hex(get_field(v, "msg"), &message)) return -1;
    CLI_CHECK(index == record->index && seed.size == 3 * a->public_bytes / 2 &&
              randomness.size == a->public_bytes / 2, "invalid PQMagic KAT input");
    CLI_CHECK(a->seeded_keypair(pk, sk, seed.data) == 0, "keygen failed");
    SHA256(pk, a->public_bytes, hash);
    CLI_CHECK(equal_hex(hash, sizeof(hash), get_field(v, "pk_sha256")), "PQMagic KAT public key mismatch");
    SHA256(sk, a->secret_bytes, hash);
    CLI_CHECK(equal_hex(hash, sizeof(hash), get_field(v, "sk_sha256")), "PQMagic KAT secret key mismatch");
    CLI_CHECK(a->seeded_sign(signature, &length, message.data, message.size, randomness.data, sk) == 0 &&
              length == expected_length && length <= a->output_bytes, "internal signing failed");
    SHA256(signature, length, hash);
    CLI_CHECK(equal_hex(hash, sizeof(hash), get_field(v, "sig_sha256")), "PQMagic KAT core signature mismatch");
    CLI_CHECK(a->verify_core(signature, length, message.data, message.size, pk) == 0, "internal verification failed");
    return 0;
}

static int sphincs_record(const Fields *v, RecordContext *record)
{
    const Algorithm *a = record->algorithm;
    Bytes seed, message, signed_message;
    size_t index, message_len, signed_len, length = a->output_bytes, n = a->public_bytes / 2;
    Byte *pk = cli_alloc(a->public_bytes), *sk = cli_alloc(a->secret_bytes), *signature = cli_alloc(length);
    Byte *key_seed = cli_alloc(3*n), *randomness = cli_alloc(n);
    if (number(get_field(v, "count"), &index) || number(get_field(v, "mlen"), &message_len) ||
        number(get_field(v, "smlen"), &signed_len) || hex(get_field(v, "seed"), &seed) ||
        hex(get_field(v, "msg"), &message) || hex(get_field(v, "sm"), &signed_message)) return -1;
    CLI_CHECK(index == record->index && seed.size == 48 && message_len == message.size, "invalid NIST input");
    CLI_CHECK(signed_len == signed_message.size && signed_len == length + message_len &&
              !memcmp(signed_message.data + length, message.data, message_len), "invalid NIST signed message");
    pqcli_drbg_init(seed.data, NULL);
    CLI_CHECK(pqcli_drbg_randombytes(key_seed, 3*n) == 0 && pqcli_drbg_randombytes(randomness, n) == 0, "NIST DRBG failed");
    CLI_CHECK(a->seeded_keypair(pk, sk, key_seed) == 0, "keygen failed");
    CLI_CHECK(equal_hex(pk, a->public_bytes, get_field(v, "pk")) && equal_hex(sk, a->secret_bytes, get_field(v, "sk")), "NIST key mismatch");
    CLI_CHECK(a->seeded_sign(signature, &length, message.data, message.size, randomness, sk) == 0 &&
              length == a->output_bytes && !memcmp(signature, signed_message.data, length), "NIST core signature mismatch");
    CLI_CHECK(a->verify_core(signature, length, message.data, message.size, pk) == 0, "NIST internal verification failed");
    return 0;
}

typedef struct {
    const Algorithm *algorithm;
    char selected[64];
    Field keys[1024];
    size_t key_count, counts[3], external_sign, external_verify;
} AcvpContext;

static int acvp_record(Fields *v, AcvpContext *state)
{
    const Algorithm *a = state->algorithm;
    const char *operations[] = {"KeyGen", "Sign-Message", "Verify-Message-Public"};
    char *operation = NULL, *key_id;
    size_t kind, i;
    Bytes key, message, context, expected;
    for (kind = 0; kind < 3; ++kind) if ((operation = get_field(v, operations[kind])) != NULL) break;
    if (!operation) return 0;
    key_id = strchr(operation, ':');
    if (key_id) *key_id++ = '\0';
    if (strcmp(operation, state->selected)) return 0;
    if (kind == 0) {
        Bytes seed;
        Byte *pk = cli_alloc(a->public_bytes), *sk = cli_alloc(a->secret_bytes);
        if (hex(get_field(v, "hexseed"), &seed)) return -1;
        CLI_CHECK(seed.size == 3 * a->public_bytes / 2, "invalid ACVP seed");
        CLI_CHECK(a->seeded_keypair(pk, sk, seed.data) == 0, "ACVP keygen failed");
        CLI_CHECK(equal_hex(pk, a->public_bytes, get_field(v, "hexpub")) &&
                  equal_hex(sk, a->secret_bytes, get_field(v, "hexpriv")), "ACVP key mismatch");
    } else {
        const char *encoding = get_field(v, "message-encoding");
        int external, accepted, status;
        CLI_CHECK(encoding && (!strcmp(encoding, "0") || !strcmp(encoding, "1")), "unsupported ACVP message encoding");
        external = !strcmp(encoding, "1");
        for (i = 0; i < state->key_count; ++i) if (key_id && !strcmp(state->keys[i].name, key_id)) break;
        CLI_CHECK(i < state->key_count, "missing ACVP key");
        if (hex(state->keys[i].value, &key) || hex(get_field(v, "Input"), &message) ||
            hex(get_field(v, "Output"), &expected)) return -1;
        context.data = NULL; context.size = 0;
        if (external) {
            const char *value = get_field(v, "hexcontext-string");
            if (hex(value ? value : "", &context)) return -1;
            CLI_CHECK(context.size <= 255, "ACVP context too long");
        }
        if (kind == 1) {
            const char *deterministic = get_field(v, "deterministic");
            Bytes randomness;
            size_t length = a->output_bytes, n = a->public_bytes / 2;
            Byte *signature = cli_alloc(length);
            CLI_CHECK(key.size == a->secret_bytes && deterministic, "invalid ACVP secret key or mode");
            if (!strcmp(deterministic, "1")) { randomness.data = key.data + 2*n; randomness.size = n; }
            else if (hex(get_field(v, "hextest-entropy"), &randomness)) return -1;
            CLI_CHECK(randomness.size == n, "invalid ACVP randomness");
            if (external) {
                /* Pass the original message/context directly to the public API. */
                kat_set_randomness(randomness.data, randomness.size);
                status = context.size ? a->sign_ctx(signature, &length, message.data, message.size, context.data, context.size, key.data)
                                      : a->sign(signature, &length, message.data, message.size, key.data);
                kat_clear_randomness();
                ++state->external_sign;
            } else status = a->seeded_sign(signature, &length, message.data, message.size, randomness.data, key.data);
            CLI_CHECK(status == 0 && length <= a->output_bytes && length == expected.size &&
                      !memcmp(signature, expected.data, length), "ACVP signature mismatch");
        } else {
            const char *result = get_field(v, "Result");
            CLI_CHECK(key.size == a->public_bytes, "invalid ACVP public key");
            if (external) {
                accepted = (context.size ? a->verify_ctx(expected.data, expected.size, message.data, message.size, context.data, context.size, key.data)
                                         : a->verify(expected.data, expected.size, message.data, message.size, key.data)) == 0;
                ++state->external_verify;
            } else accepted = a->verify_core(expected.data, expected.size, message.data, message.size, key.data) == 0;
            CLI_CHECK(accepted == (!result || strcmp(result, "VERIFY_ERROR")), "ACVP verification mismatch");
        }
    }
    ++state->counts[kind];
    return 0;
}

static int slh(const Algorithm *a)
{
    AcvpContext *state = cli_alloc(sizeof(*state));
    const char *suffixes[] = {"keygen", "siggen", "sigver"};
    size_t file;
    state->algorithm = a;
    snprintf(state->selected, sizeof(state->selected), "SLH-DSA-%s-%.4s", !strncmp(a->parameter, "sha2-", 5) ? "SHA2" : "SHAKE", strchr(a->parameter, '-') + 1);
    for (file = 0; file < 3; ++file) {
        char path[CLI_PATH_MAX], *cursor, *line;
        Bytes text;
        Fields fields = {0};
        state->key_count = 0;
        snprintf(path, sizeof(path), "slh-dsa/%s.txt.gz", suffixes[file]);
        if (fixture(path, &text)) return -1;
        cursor = (char *)text.data;
        while ((line = next_line(&cursor)) != NULL) {
            char *name, *value, *colon;
            if (*line == '#') continue;
            if (!*line) {
                if (fields.count && acvp_record(&fields, state)) return -1;
                fields.count = 0; continue;
            }
            if (split_field(line, &name, &value)) return -1;
            if (!strcmp(name, "PrivateKeyRaw") || !strcmp(name, "PublicKeyRaw")) {
                char *second;
                colon = strchr(value, ':'); second = colon ? strchr(colon + 1, ':') : NULL;
                CLI_CHECK(second && state->key_count < 1024, "invalid ACVP key");
                *colon = '\0';
                state->keys[state->key_count++] = (Field){value, second + 1};
                continue;
            }
            if (!strcmp(name, "Ctrl") || !strcmp(name, "CtrlOut")) {
                colon = strchr(value, ':'); CLI_CHECK(colon != NULL, "invalid ACVP control");
                *colon = '\0'; name = value; value = colon + 1;
            }
            if (put_field(&fields, name, value)) return -1;
        }
        if (fields.count && acvp_record(&fields, state)) return -1;
    }
    CLI_CHECK(state->counts[0] == 10 && state->counts[1] == 28 && state->counts[2] == 28 &&
              state->external_sign && state->external_verify, "incomplete internal/public ACVP coverage");
    return 0;
}

int cli_check_saved(const Algorithm *a)
{
    char path[CLI_PATH_MAX];
    Bytes text;
    RecordContext context = {a, 0};
    if (!strcmp(a->family, "slh-dsa") || !strcmp(a->family, "sphincs-a")) {
        if (!strncmp(a->parameter, "sm3-", 4) || strstr(a->parameter, "-robust")) {
            snprintf(path, sizeof(path), "%s/pqmagic-%s.txt", a->family, a->parameter);
            if (fixture(path, &text) || records(&text, 0, &context, pqmagic_record)) return -1;
            CLI_CHECK(context.index == 2, "expected two PQMagic KAT vectors");
            return 0;
        }
        if (!strcmp(a->family, "slh-dsa")) return slh(a);
        snprintf(path, sizeof(path), "sphincs-a/%s.rsp.gz", a->parameter);
        if (fixture(path, &text) || records(&text, 0, &context, sphincs_record)) return -1;
        CLI_CHECK(context.index == 100, "expected 100 NIST vectors");
    } else {
        const char *backend = !strcmp(PQMAGIC_HASH_BACKEND, "SHAKE") ? "fips202" : "sm3";
        snprintf(path, sizeof(path), "%s/%s-%s.txt", a->family, backend, a->parameter);
        if (fixture(path, &text) || records(&text, 1, &context, legacy_record)) return -1;
        CLI_CHECK(context.index == 10, "expected 10 original vectors");
    }
    return 0;
}

int cli_add_saved_tests(TestCase *tests, size_t *count, const Algorithm *algorithms, size_t algorithm_count)
{
    static char ids[CLI_MAX_TESTS][128];
    size_t i, id_count = 0;
    CLI_CHECK(*count < CLI_MAX_TESTS, "too many tests");
    tests[(*count)++] = (TestCase){"kat_fixture_integrity", "common", "fixtures", "kat", TEST_INTEGRITY, NULL, NULL, NULL};
    for (i = 0; i < algorithm_count; ++i) {
        const Algorithm *a = &algorithms[i];
        if (!a->seeded_keypair) continue;
        CLI_CHECK(*count < CLI_MAX_TESTS && id_count < CLI_MAX_TESTS, "too many tests");
        if (!strcmp(a->family, "kyber")) snprintf(ids[id_count], sizeof(ids[0]), "saved_kyber_%lu", strtoul(a->parameter, NULL, 10) / 256);
        else snprintf(ids[id_count], sizeof(ids[0]), "saved_%s", a->fixture_name);
        tests[(*count)++] = (TestCase){ids[id_count++], a->family, a->parameter, "kat", TEST_SAVED, NULL, NULL, a};
    }
    return 0;
}
