// Copyright (c) 2024-present The Tidecoin developers
// Copyright (c) 2026-present The Bells Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <pq/cleanse.h>

#include <stddef.h>
#include <stdint.h>

#include <pq/falcon-512/api.h>
#include <pq/falcon-512/inner.h>

int bells_falcon512_is_valid_pubkey(const uint8_t* pk, size_t pklen)
{
    if (pklen != PQCLEAN_FALCON512_CLEAN_CRYPTO_PUBLICKEYBYTES || pk[0] != 9) {
        return 0;
    }
    uint16_t h[512];
    return PQCLEAN_FALCON512_CLEAN_modq_decode(h, 9, pk + 1, pklen - 1) == pklen - 1;
}

int bells_falcon512_pubkey_from_sk(const uint8_t* sk, size_t sklen,
                                      uint8_t* pk, size_t pklen)
{
    if (sklen != PQCLEAN_FALCON512_CLEAN_CRYPTO_SECRETKEYBYTES ||
        pklen != PQCLEAN_FALCON512_CLEAN_CRYPTO_PUBLICKEYBYTES) {
        return -1;
    }

    int8_t f[512];
    int8_t g[512];
    uint16_t h[512];
    union {
        uint8_t b[2 * 512 * sizeof(uint16_t)];
        uint16_t dummy_u16;
    } tmp;

    int result = -1;
    size_t u = 1;
    size_t v = PQCLEAN_FALCON512_CLEAN_trim_i8_decode(
        f, 9, PQCLEAN_FALCON512_CLEAN_max_fg_bits[9],
        sk + u, sklen - u);
    if (v == 0) {
        goto cleanup;
    }
    u += v;
    v = PQCLEAN_FALCON512_CLEAN_trim_i8_decode(
        g, 9, PQCLEAN_FALCON512_CLEAN_max_fg_bits[9],
        sk + u, sklen - u);
    if (v == 0) {
        goto cleanup;
    }

    if (!PQCLEAN_FALCON512_CLEAN_compute_public(h, f, g, 9, tmp.b)) {
        goto cleanup;
    }

    pk[0] = 0x00 + 9;
    v = PQCLEAN_FALCON512_CLEAN_modq_encode(
        pk + 1, PQCLEAN_FALCON512_CLEAN_CRYPTO_PUBLICKEYBYTES - 1,
        h, 9);
    if (v != PQCLEAN_FALCON512_CLEAN_CRYPTO_PUBLICKEYBYTES - 1) {
        goto cleanup;
    }

    result = 0;
cleanup:
    pq_cleanse(&f, sizeof f);
    pq_cleanse(&g, sizeof g);
    pq_cleanse(&h, sizeof h);
    pq_cleanse(&tmp, sizeof tmp);
    return result;
}
