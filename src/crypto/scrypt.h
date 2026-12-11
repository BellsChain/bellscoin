#ifndef BITCOIN_CRYPTO_SCRYPT_H
#define BITCOIN_CRYPTO_SCRYPT_H

#include <cstddef>
#include <cstdint>

static const int SCRYPT_SCRATCHPAD_SIZE = 131072 + 63;

void scrypt_1024_1_1_256(const char *input, char *output);
void scrypt_1024_1_1_256_sp_generic(const char *input, char *output, char *scratchpad);

// USE_SSE2 is set by the build for the crypto library alone, when the
// instruction set that the whole build may use has SSE2 (always on x86_64).
// scrypt_1024_1_1_256() then calls the SSE2 implementation. There is no
// selection at run time.
#if defined(USE_SSE2)
void scrypt_1024_1_1_256_sp_sse2(const char *input, char *output, char *scratchpad);
#endif

/** The implementation that scrypt_1024_1_1_256() uses in this build: "sse2" or "generic". */
const char* scrypt_implementation();

void
PBKDF2_SHA256(const uint8_t *passwd, size_t passwdlen, const uint8_t *salt,
    size_t saltlen, uint64_t c, uint8_t *buf, size_t dkLen);

#ifndef __FreeBSD__
static inline uint32_t le32dec(const void *pp)
{
        const uint8_t *p = (uint8_t const *)pp;
        return ((uint32_t)(p[0]) + ((uint32_t)(p[1]) << 8) +
            ((uint32_t)(p[2]) << 16) + ((uint32_t)(p[3]) << 24));
}

static inline void le32enc(void *pp, uint32_t x)
{
        uint8_t *p = (uint8_t *)pp;
        p[0] = x & 0xff;
        p[1] = (x >> 8) & 0xff;
        p[2] = (x >> 16) & 0xff;
        p[3] = (x >> 24) & 0xff;
}
#endif

#endif // BITCOIN_CRYPTO_SCRYPT_H
