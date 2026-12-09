// Copyright (c) 2026-present The Tidecoin developers
// Copyright (c) 2026-present The Bells Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#ifndef BITCOIN_PQ_PQHD_KEYGEN_H
#define BITCOIN_PQ_PQHD_KEYGEN_H

#include <pq/pq_api.h>
#include <pq/pqhd_kdf.h>

#include <atomic>
#include <cstdint>
#include <span>
#include <vector>

namespace pq {

/** A Falcon key generation can fail for a seed, with a small probability. The key
 *  generation of the wallet then takes the next block of the stream, up to this many. */
constexpr unsigned int kDeterministicKeyGenMaxAttempts = 1024;

// Test-only override to force deterministic PQHD keygen attempts to fail.
inline std::atomic<int> g_deterministic_keygen_test_fail_count{0};

inline void SetDeterministicKeyGenTestFailCount(int count)
{
    g_deterministic_keygen_test_fail_count.store(count, std::memory_order_relaxed);
}

inline int GetDeterministicKeyGenTestFailCount()
{
    return g_deterministic_keygen_test_fail_count.load(std::memory_order_relaxed);
}

inline bool ConsumeDeterministicKeyGenTestFail()
{
    int expected = g_deterministic_keygen_test_fail_count.load(std::memory_order_relaxed);
    while (expected > 0) {
        if (g_deterministic_keygen_test_fail_count.compare_exchange_weak(
                expected, expected - 1, std::memory_order_relaxed)) {
            return true;
        }
    }
    return false;
}

/** PQHD v1+ deterministic key generation. */
[[nodiscard]] bool KeyGenFromSeed(uint32_t pqhd_version,
                                  SchemeId scheme_id,
                                  std::span<const uint8_t, 64> key_material,
                                  std::vector<uint8_t>& pk_out,
                                  SecureKeyBytes& sk_out);

/** PQHD v1+ key generation from an untrusted byte span (length must be 64). */
[[nodiscard]] bool KeyGenFromSeedBytes(uint32_t pqhd_version,
                                       SchemeId scheme_id,
                                       std::span<const uint8_t> key_material,
                                       std::vector<uint8_t>& pk_out,
                                       SecureKeyBytes& sk_out);

/** PQHD v1+ key generation from strongly-typed leaf material (scheme id + key material bound together). */
[[nodiscard]] bool KeyGenFromLeafMaterial(uint32_t pqhd_version,
                                          const pqhd::LeafMaterialV1& leaf_material,
                                          std::vector<uint8_t>& pk_out,
                                          SecureKeyBytes& sk_out);

} // namespace pq

#endif // BITCOIN_PQ_PQHD_KEYGEN_H
