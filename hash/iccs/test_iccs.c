#include <stdio.h>
#include "../../sig/aigis-sig-plus/std/drng.h"
#include "auxfunc_impl.h"
#include "drng_impl.h"
#include "xof_impl.h"

#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr, "ICCS regression failed at line %d\n", __LINE__); return 1; \
} } while (0)

static int equals_hex(const uint8_t *actual, const char *expected)
{
    for (size_t i = 0; expected[2*i]; ++i) {
        unsigned int value;
        if (sscanf(expected + 2*i, "%2x", &value) != 1 || actual[i] != value) return 0;
    }
    return 1;
}

int main(int argc, char **argv)
{
    uint8_t output[256], expected[256], overlap[256];
    const uint8_t bits[] = {0xa5, 0x58};
    (void)argv;
    CHECK(sm3hash(256, (const uint8_t *)"abc", 24, output) == 0);
    CHECK(equals_hex(output, "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"));

    /* Bit-oriented compatibility fixtures captured from the submitted helpers. */
    CHECK(sm3hash(256, bits, 13, output) == 0);
    CHECK(equals_hex(output, "de006c5fde09a66696d6d28bc144b235d5d214387046f7de55aa513d031a8806"));
    CHECK(pseudohash(512, bits, 13, output) == 0);
    CHECK(equals_hex(output, "6bdcd8e0ae727d77d982eaa94a8ba23bdda554d812adfc62509de09c81999b86ff956ce2d054341f6b21c45cb64f10eb017207bfb1c55dba0c2a87bc0592dd8f"));
    CHECK(pseudohash(768, bits, 13, output) == 0);
    CHECK(equals_hex(output, "b88e68b97368feb4c060c7678ff4d61a639a232563b22bde9483e649231f3d2e4c1b9384d2e323e51924fa2b05bf55caf3a2462634a8aff0afc4aa3f0ef6ff6041f440fe515f763f4546e6dd20c135d7340476893c74e897ea75a4b1cc5a6dd6"));
    CHECK(pseudohash(1024, bits, 13, output) == 0);
    CHECK(equals_hex(output, "c71af62a4c3eff7b8d2fcb819029a8605642d3e4a5dc45e4b6fa76c01108c07408afdc23261bc22e78f17d5eb619fff2c080f6c232640716c993d248d73104917366dae66a24fd4c690cf710a3e223859e96175e2c960fffb401e23efb78d304a1f76a91c6a66d624027aacb2066d721f24b83b1b0424579555265b2544485f0"));
    CHECK(pseudoXOF(269, bits, 13, output) == 0);
    CHECK(equals_hex(output, "6170f6474c3838bc38eda9a638f00d611bad335524336a88f83f570965aae6688870"));

    for (size_t length = 0; length <= 128; ++length) {
        for (size_t i = 0; i < length; ++i) overlap[i] = (uint8_t)i;
        CHECK(pseudoXOF(sizeof(expected)*8, overlap, length*8, expected) == 0);
        hash_context ctx, copy;
        hash_init(&ctx, 256);
        hash_update(&ctx, overlap, length / 2);
        hash_copy(&copy, &ctx);
        hash_update(&copy, overlap + length / 2, length - length / 2);
        hash_final(&copy);
        hash_squeeze(&copy, output, 7);
        hash_squeeze(&copy, output + 7, sizeof(output) - 7);
        CHECK(memcmp(output, expected, sizeof(output)) == 0);
        CHECK(pseudoXOF(sizeof(overlap)*8, overlap, length*8, overlap) == 0);
        CHECK(memcmp(overlap, expected, sizeof(overlap)) == 0);
        hash_clear(&ctx);
        hash_clear(&copy);
    }

    hash_context_x4 four;
    uint32_t tags[4] = {0x01020304, 0x12345678, 0xabcdef01, 0xffeeddcc};
    uint8_t lanes[4][32], *lane_outputs[4] = {lanes[0], lanes[1], lanes[2], lanes[3]};
    hash_init_prefix_x4(&four, 256, 9);
    hash_update_x4_uint32s_le(&four, tags);
    hash_final_x4(&four);
    hash_squeeze_x4(&four, lane_outputs, 32);
    for (size_t i = 0; i < 4; ++i) {
        uint8_t input[5] = {9, (uint8_t)tags[i], (uint8_t)(tags[i] >> 8),
                           (uint8_t)(tags[i] >> 16), (uint8_t)(tags[i] >> 24)};
        CHECK(pseudoXOF(256, input, sizeof(input)*8, expected) == 0);
        CHECK(memcmp(expected, lanes[i], 32) == 0);
    }
    hash_clear_x4(&four);

    DRNG_ctx drng = {{0}, {0}, {0}}, snapshot;
    CHECK(get_random_number(&drng, output, 8) != 0);
    CHECK(init_random_number(&drng, (const uint8_t *)"ICCS regression", 15) == 0);
    CHECK(get_random_number(&drng, output, 13) == 0);
    CHECK(equals_hex(output, "90c8"));
    CHECK(get_random_number(&drng, output, 512) == 0);
    CHECK(equals_hex(output, "66f2f060f7d48d239ad9dc26dace633bee0ffafcda465b4228b9916e86ab4f598a61e7b2fa3aa6b50567e61fae929d913e62b574affa0f6bdd8ca00ea98f2fa4"));
    snapshot = drng;
    CHECK(init_random_number(&drng, bits, UINT64_MAX) != 0);
    CHECK(get_random_number(&drng, NULL, 8) != 0);
    CHECK(memcmp(&drng, &snapshot, sizeof(drng)) == 0);
    memset(output, 0xa5, sizeof(output));
    CHECK(pseudohash(1024, bits, UINT64_MAX, output) != 0);
    CHECK(pseudoXOF(UINT64_MAX, bits, 13, output) != 0);
    CHECK(pseudoXOF(256, bits, UINT64_MAX, output) != 0);
    CHECK(sm3hash(256, NULL, 1, output) != 0);
    for (size_t i = 0; i < sizeof(output); ++i) CHECK(output[i] == 0xa5);

    if (argc > 1) {
        /* Independent OpenSSL SM3 fixtures across the old 32-bit bit-count boundary. */
        static const uint8_t zeros[65536] = {0};
        iccs_sm3_ctx ctx;
        iccs_sm3_init(&ctx);
        for (size_t i = 0; i < 8192; ++i)
            CHECK(iccs_sm3_update_bits(&ctx, zeros, sizeof(zeros)*8) == 0);
        iccs_sm3_final(&ctx, output);
        CHECK(equals_hex(output, "7927ca8884a535d9a4d80986f7c478a790013ee370836dfb86a36b4443c86533"));
        CHECK(iccs_sm3_update_bits(&ctx, zeros, 8) == 0);
        iccs_sm3_final(&ctx, output);
        CHECK(equals_hex(output, "1860c1d3654409dd1bbc7aea48889ae732d3aa767f282add9cea59a059fc6d1f"));
    }
    puts("ICCS bit input, overlap, streaming, DRNG and length checks passed");
    return 0;
}
