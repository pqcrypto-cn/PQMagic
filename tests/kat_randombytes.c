/* Test-only replacement for utils/randombytes.c. Never link into a production
 * library. The KAT runner supplies exactly the randomness in each saved vector. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static uint8_t kat_randomness[128];
static size_t kat_available;
static size_t kat_consumed;
static int kat_active;

void kat_set_randomness(const uint8_t *input, size_t length);
void randombytes(uint8_t *output, size_t length);
void kat_clear_randomness(void);
#ifdef PQMAGIC_KAT_SYSTEM_FALLBACK
void pqcli_system_randombytes(uint8_t *output, size_t length);
#endif

void kat_set_randomness(const uint8_t *input, size_t length)
{
    if (length > sizeof(kat_randomness)) abort();
    memcpy(kat_randomness, input, length);
    kat_available = length;
    kat_consumed = 0;
    kat_active = 1;
}

void kat_clear_randomness(void)
{
    if (kat_active && kat_consumed != kat_available) abort();
    kat_active = 0;
}

void randombytes(uint8_t *output, size_t length)
{
#ifdef PQMAGIC_KAT_SYSTEM_FALLBACK
    if (!kat_active) {
        pqcli_system_randombytes(output, length);
        return;
    }
#endif
    if (length > kat_available - kat_consumed) abort();
    memcpy(output, kat_randomness + kat_consumed, length);
    kat_consumed += length;
}
