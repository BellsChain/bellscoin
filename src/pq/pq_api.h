#ifndef BITCOIN_PQ_PQ_API_H
#define BITCOIN_PQ_PQ_API_H

#include <pq/pq_scheme.h>
#include <pq/randombytes.h>
#include <pq/ml-kem-512/api.h>

#include <support/allocators/secure.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <span>
#include <vector>

extern "C" {
int bells_falcon512_is_valid_pubkey(const uint8_t* pk, size_t pklen);
int bells_falcon1024_is_valid_pubkey(const uint8_t* pk, size_t pklen);
int bells_falcon512_pubkey_from_sk(const uint8_t* sk, size_t sklen,
                                      uint8_t* pk, size_t pklen);
int bells_falcon1024_pubkey_from_sk(const uint8_t* sk, size_t sklen,
                                       uint8_t* pk, size_t pklen);
int bells_mldsa44_pubkey_from_sk(const uint8_t* sk, size_t sklen,
                                    uint8_t* pk, size_t pklen);
int bells_mldsa65_pubkey_from_sk(const uint8_t* sk, size_t sklen,
                                    uint8_t* pk, size_t pklen);
int bells_mldsa87_pubkey_from_sk(const uint8_t* sk, size_t sklen,
                                    uint8_t* pk, size_t pklen);
}

namespace pq {

/** Secure byte container (locked + cleansed on deallocation). */
using SecureKeyBytes = std::vector<uint8_t, secure_allocator<uint8_t>>;

constexpr unsigned int kFalconSignMaxAttempts = 10000;

// Test-only override to force Falcon sign attempts to fail (simulates PQClean failures).
inline std::atomic<int> g_falcon_sign_test_fail_count{0};

inline void SetFalconSignTestFailCount(int count)
{
    g_falcon_sign_test_fail_count.store(count, std::memory_order_relaxed);
}

inline int GetFalconSignTestFailCount()
{
    return g_falcon_sign_test_fail_count.load(std::memory_order_relaxed);
}

inline bool ConsumeFalconSignTestFail()
{
    int expected = g_falcon_sign_test_fail_count.load(std::memory_order_relaxed);
    while (expected > 0) {
        if (g_falcon_sign_test_fail_count.compare_exchange_weak(
                expected, expected - 1, std::memory_order_relaxed)) {
            return true;
        }
    }
    return false;
}

constexpr size_t MLKEM512_PUBLICKEY_BYTES = PQCLEAN_MLKEM512_CLEAN_CRYPTO_PUBLICKEYBYTES;
constexpr size_t MLKEM512_SECRETKEY_BYTES = PQCLEAN_MLKEM512_CLEAN_CRYPTO_SECRETKEYBYTES;
constexpr size_t MLKEM512_CIPHERTEXT_BYTES = PQCLEAN_MLKEM512_CLEAN_CRYPTO_CIPHERTEXTBYTES;
constexpr size_t MLKEM512_SHARED_SECRET_BYTES = PQCLEAN_MLKEM512_CLEAN_CRYPTO_BYTES;
constexpr size_t MLKEM512_KEYPAIR_COINS_BYTES = 2 * MLKEM512_SHARED_SECRET_BYTES;

class MLKEM512Keypair
{
public:
    MLKEM512Keypair() = default;
    ~MLKEM512Keypair();
    MLKEM512Keypair(const MLKEM512Keypair&) = delete;
    MLKEM512Keypair& operator=(const MLKEM512Keypair&) = delete;
    MLKEM512Keypair(MLKEM512Keypair&&) = delete;
    MLKEM512Keypair& operator=(MLKEM512Keypair&&) = delete;

    bool Generate();
    bool GenerateDeterministic(std::span<const uint8_t> coins);
    bool Set(std::span<const uint8_t> pk, std::span<const uint8_t> sk);

    /** Erase the keypair and return to the uninitialized state. */
    void Clear() noexcept;

    bool IsInitialized() const noexcept { return m_initialized; }
    std::span<const uint8_t> PublicKey() const noexcept { return m_pk; }
    std::span<const uint8_t> SecretKey() const noexcept { return m_sk; }

private:
    std::array<uint8_t, MLKEM512_PUBLICKEY_BYTES> m_pk{};
    std::array<uint8_t, MLKEM512_SECRETKEY_BYTES> m_sk{};
    bool m_initialized{false};
};

bool MLKEM512Encaps(std::span<const uint8_t> pk,
                    std::span<uint8_t> ct,
                    std::span<uint8_t> ss);
bool MLKEM512EncapsDeterministic(std::span<const uint8_t> pk,
                                 std::span<const uint8_t> coins,
                                 std::span<uint8_t> ct,
                                 std::span<uint8_t> ss);
bool MLKEM512Decaps(std::span<const uint8_t> ct,
                    std::span<const uint8_t> sk,
                    std::span<uint8_t> ss);

inline bool ComputeMLDSA44PublicKey(std::span<const unsigned char> sk,
                                    std::span<unsigned char> pk_out)
{
    return bells_mldsa44_pubkey_from_sk(sk.data(), sk.size(), pk_out.data(), pk_out.size()) == 0;
}

inline bool ComputeMLDSA65PublicKey(std::span<const unsigned char> sk,
                                    std::span<unsigned char> pk_out)
{
    return bells_mldsa65_pubkey_from_sk(sk.data(), sk.size(), pk_out.data(), pk_out.size()) == 0;
}

inline bool ComputeMLDSA87PublicKey(std::span<const unsigned char> sk,
                                    std::span<unsigned char> pk_out)
{
    return bells_mldsa87_pubkey_from_sk(sk.data(), sk.size(), pk_out.data(), pk_out.size()) == 0;
}

inline bool ComputeFalcon512PublicKey(std::span<const unsigned char> sk,
                                      std::span<unsigned char> pk_out)
{
    return bells_falcon512_pubkey_from_sk(sk.data(), sk.size(), pk_out.data(), pk_out.size()) == 0;
}

inline bool ComputeFalcon1024PublicKey(std::span<const unsigned char> sk,
                                       std::span<unsigned char> pk_out)
{
    return bells_falcon1024_pubkey_from_sk(sk.data(), sk.size(), pk_out.data(), pk_out.size()) == 0;
}

inline bool DecodePubKey(std::span<const unsigned char> raw,
                         SchemeId& id,
                         std::span<const unsigned char>& pk)
{
    if (raw.empty()) {
        return false;
    }
    const SchemeInfo* info = SchemeFromPrefix(raw[0]);
    if (!info) {
        return false;
    }
    const size_t expected = info->pubkey_bytes + 1;
    if (raw.size() != expected) {
        return false;
    }
    id = info->id;
    pk = raw.subspan(1);
    return true;
}

/** Validate a complete prefixed public-key encoding, not possession of its private key. */
inline bool IsValidPubKey(std::span<const unsigned char> prefixed_pubkey)
{
    SchemeId id{};
    std::span<const unsigned char> pk;
    if (!DecodePubKey(prefixed_pubkey, id, pk)) return false;
    switch (id) {
    case SchemeId::FALCON_512:
        return bells_falcon512_is_valid_pubkey(pk.data(), pk.size()) != 0;
    case SchemeId::FALCON_1024:
        return bells_falcon1024_is_valid_pubkey(pk.data(), pk.size()) != 0;
    case SchemeId::MLDSA_44:
    case SchemeId::MLDSA_65:
    case SchemeId::MLDSA_87:
        // A seed and packed 10-bit values: every correctly sized bit pattern
        // is an allowed public-key encoding.
        return true;
    }
    return false;
}

inline bool EncodePubKey(SchemeId id,
                         std::span<const unsigned char> pk,
                         std::vector<unsigned char>& out)
{
    const SchemeInfo* info = SchemeFromId(id);
    if (!info || pk.size() != info->pubkey_bytes) {
        return false;
    }
    out.resize(info->pubkey_bytes + 1);
    out[0] = info->prefix;
    std::copy(pk.begin(), pk.end(), out.begin() + 1);
    return true;
}

inline bool IsSecretKeyEncodingValid(const SchemeInfo& info,
                                     std::span<const unsigned char> sk)
{
    if (sk.size() != info.seckey_bytes) {
        return false;
    }
    switch (info.id) {
    case SchemeId::FALCON_512:
        return sk[0] == static_cast<unsigned char>(0x50 + 9);
    case SchemeId::FALCON_1024:
        return sk[0] == static_cast<unsigned char>(0x50 + 10);
    case SchemeId::MLDSA_44:
    case SchemeId::MLDSA_65:
    case SchemeId::MLDSA_87:
        return true;
    }
    return false;
}

inline bool DecodeSecretKey(std::span<const unsigned char> input,
                            const SchemeInfo*& info,
                            std::span<const unsigned char>& raw)
{
    if (input.empty()) {
        return false;
    }

    if (const SchemeInfo* prefixed = SchemeFromPrefix(input[0])) {
        if (input.size() == prefixed->seckey_bytes + 1) {
            raw = input.subspan(1);
            if (!IsSecretKeyEncodingValid(*prefixed, raw)) {
                return false;
            }
            info = prefixed;
            return true;
        }
    }

    return false;
}

template <typename Alloc>
inline bool EncodeSecretKey(const SchemeInfo& info,
                            std::span<const unsigned char> raw,
                            std::vector<unsigned char, Alloc>& out,
                            bool include_prefix = true)
{
    if (!IsSecretKeyEncodingValid(info, raw)) {
        return false;
    }
    if (include_prefix) {
        out.resize(raw.size() + 1);
        out[0] = info.prefix;
        std::copy(raw.begin(), raw.end(), out.begin() + 1);
        return true;
    }
    out.assign(raw.begin(), raw.end());
    return true;
}

inline bool ComputePublicKeyFromSecret(const SchemeInfo& info,
                                       std::span<const unsigned char> sk,
                                       std::span<unsigned char> pk_out)
{
    if (!IsSecretKeyEncodingValid(info, sk) || pk_out.size() != info.pubkey_bytes) {
        return false;
    }
    switch (info.id) {
    case SchemeId::FALCON_512:
        return ComputeFalcon512PublicKey(sk, pk_out);
    case SchemeId::FALCON_1024:
        return ComputeFalcon1024PublicKey(sk, pk_out);
    case SchemeId::MLDSA_44:
        return ComputeMLDSA44PublicKey(sk, pk_out);
    case SchemeId::MLDSA_65:
        return ComputeMLDSA65PublicKey(sk, pk_out);
    case SchemeId::MLDSA_87:
        return ComputeMLDSA87PublicKey(sk, pk_out);
    }
    return false;
}

inline bool GenerateKeyPair(const SchemeInfo& info,
                            std::span<unsigned char> pk,
                            std::span<unsigned char> sk)
{
    if (pk.size() != info.pubkey_bytes || sk.size() != info.seckey_bytes) {
        return false;
    }

    constexpr unsigned int kFalconKeypairMaxAttempts = 10000;
    switch (info.id) {
    case SchemeId::FALCON_512:
        for (unsigned int attempt = 0; attempt < kFalconKeypairMaxAttempts; ++attempt) {
            if (PQCLEAN_FALCON512_CLEAN_crypto_sign_keypair(pk.data(), sk.data()) == 0) {
                return true;
            }
        }
        return false;
    case SchemeId::FALCON_1024:
        for (unsigned int attempt = 0; attempt < kFalconKeypairMaxAttempts; ++attempt) {
            if (PQCLEAN_FALCON1024_CLEAN_crypto_sign_keypair(pk.data(), sk.data()) == 0) {
                return true;
            }
        }
        return false;
    case SchemeId::MLDSA_44:
        return PQCLEAN_MLDSA44_CLEAN_crypto_sign_keypair(pk.data(), sk.data()) == 0;
    case SchemeId::MLDSA_65:
        return PQCLEAN_MLDSA65_CLEAN_crypto_sign_keypair(pk.data(), sk.data()) == 0;
    case SchemeId::MLDSA_87:
        return PQCLEAN_MLDSA87_CLEAN_crypto_sign_keypair(pk.data(), sk.data()) == 0;
    }
    return false;
}

/** Size of the seed of GenerateKeyPairFromSeed. */
constexpr size_t KeyGenSeedBytes(const SchemeInfo& info)
{
    switch (info.id) {
    case SchemeId::FALCON_512:
    case SchemeId::FALCON_1024:
        return 48;
    case SchemeId::MLDSA_44:
    case SchemeId::MLDSA_65:
    case SchemeId::MLDSA_87:
        return 32;
    }
    return 0;
}

/** One key generation from a seed: the same seed always gives the same key pair.
 *  A Falcon seed can fail, with a small probability; the caller then uses another seed. */
inline bool GenerateKeyPairFromSeed(const SchemeInfo& info,
                                    std::span<const unsigned char> seed,
                                    std::span<unsigned char> pk,
                                    std::span<unsigned char> sk)
{
    if (seed.size() != KeyGenSeedBytes(info) || pk.size() != info.pubkey_bytes || sk.size() != info.seckey_bytes) {
        return false;
    }
    switch (info.id) {
    case SchemeId::FALCON_512:
        return PQCLEAN_FALCON512_CLEAN_crypto_sign_keypair_deterministic(pk.data(), sk.data(), seed.data(), seed.size()) == 0;
    case SchemeId::FALCON_1024:
        return PQCLEAN_FALCON1024_CLEAN_crypto_sign_keypair_deterministic(pk.data(), sk.data(), seed.data(), seed.size()) == 0;
    case SchemeId::MLDSA_44:
        return PQCLEAN_MLDSA44_CLEAN_crypto_sign_keypair_deterministic(pk.data(), sk.data(), seed.data(), seed.size()) == 0;
    case SchemeId::MLDSA_65:
        return PQCLEAN_MLDSA65_CLEAN_crypto_sign_keypair_deterministic(pk.data(), sk.data(), seed.data(), seed.size()) == 0;
    case SchemeId::MLDSA_87:
        return PQCLEAN_MLDSA87_CLEAN_crypto_sign_keypair_deterministic(pk.data(), sk.data(), seed.data(), seed.size()) == 0;
    }
    return false;
}

/** Produce an unpadded Falcon signature of at most max_sig_len bytes. Local
 *  signing passes info.sig_bytes_sign_max, the bound used for fee estimates. */
inline bool SignFalcon(const SchemeInfo& info,
                       std::span<const unsigned char> msg,
                       std::span<const unsigned char> sk,
                       std::vector<unsigned char>& sig_out,
                       size_t max_sig_len)
{
    // PQClean does not take a buffer capacity. Keep its full output buffer even
    // though we only return signatures that fit the smaller local signing bound.
    sig_out.resize(info.sig_bytes_max);
    for (unsigned int attempt = 0; attempt < kFalconSignMaxAttempts; ++attempt) {
        if (ConsumeFalconSignTestFail()) {
            continue;
        }
        size_t sig_len = 0;
        int result;
        switch (info.id) {
        case SchemeId::FALCON_512:
            result = PQCLEAN_FALCON512_CLEAN_crypto_sign_signature(
                sig_out.data(), &sig_len, msg.data(), msg.size(), sk.data());
            break;
        case SchemeId::FALCON_1024:
            result = PQCLEAN_FALCON1024_CLEAN_crypto_sign_signature(
                sig_out.data(), &sig_len, msg.data(), msg.size(), sk.data());
            break;
        default:
            sig_out.clear();
            return false;
        }
        if (result == 0 && sig_len > 0 && sig_len <= max_sig_len) {
            sig_out.resize(sig_len);
            return true;
        }
        // A longer compressed signature is valid, but would exceed the wallet's
        // estimate. Sign again with fresh randomness; never truncate or pad it.
    }
    sig_out.clear();
    return false;
}

/** Sign msg. Falcon signatures are at most info.sig_bytes_sign_max bytes long. */
inline bool Sign(const SchemeInfo& info,
                 std::span<const unsigned char> msg,
                 std::span<const unsigned char> sk,
                 std::vector<unsigned char>& sig_out)
{
    if (sk.size() != info.seckey_bytes) {
        return false;
    }
    size_t sig_len{0};
    int result{-1};
    switch (info.id) {
    case SchemeId::FALCON_512:
    case SchemeId::FALCON_1024:
        return SignFalcon(info, msg, sk, sig_out, info.sig_bytes_sign_max);
    case SchemeId::MLDSA_44:
        sig_out.resize(info.sig_bytes_max);
        result = PQCLEAN_MLDSA44_CLEAN_crypto_sign_signature(sig_out.data(), &sig_len, msg.data(), msg.size(), sk.data());
        break;
    case SchemeId::MLDSA_65:
        sig_out.resize(info.sig_bytes_max);
        result = PQCLEAN_MLDSA65_CLEAN_crypto_sign_signature(sig_out.data(), &sig_len, msg.data(), msg.size(), sk.data());
        break;
    case SchemeId::MLDSA_87:
        sig_out.resize(info.sig_bytes_max);
        result = PQCLEAN_MLDSA87_CLEAN_crypto_sign_signature(sig_out.data(), &sig_len, msg.data(), msg.size(), sk.data());
        break;
    }
    if (result != 0) {
        sig_out.clear();
        return false;
    }
    sig_out.resize(sig_len);
    return true;
}

/** Verify sig over msg. The rules are strict: a Falcon signature is the canonical compressed
 *  encoding and is used up to its last byte; an ML-DSA signature has exactly its fixed length. */
inline bool Verify(const SchemeInfo& info,
                   std::span<const unsigned char> msg,
                   std::span<const unsigned char> sig,
                   std::span<const unsigned char> pk)
{
    if (pk.size() != info.pubkey_bytes) {
        return false;
    }
    switch (info.id) {
    case SchemeId::FALCON_512:
        return PQCLEAN_FALCON512_CLEAN_crypto_sign_verify(sig.data(), sig.size(), msg.data(), msg.size(), pk.data()) == 0;
    case SchemeId::FALCON_1024:
        return PQCLEAN_FALCON1024_CLEAN_crypto_sign_verify(sig.data(), sig.size(), msg.data(), msg.size(), pk.data()) == 0;
    case SchemeId::MLDSA_44:
        return PQCLEAN_MLDSA44_CLEAN_crypto_sign_verify(sig.data(), sig.size(), msg.data(), msg.size(), pk.data()) == 0;
    case SchemeId::MLDSA_65:
        return PQCLEAN_MLDSA65_CLEAN_crypto_sign_verify(sig.data(), sig.size(), msg.data(), msg.size(), pk.data()) == 0;
    case SchemeId::MLDSA_87:
        return PQCLEAN_MLDSA87_CLEAN_crypto_sign_verify(sig.data(), sig.size(), msg.data(), msg.size(), pk.data()) == 0;
    }
    return false;
}

/** Verify with a public key that starts with its scheme prefix. */
inline bool VerifyPrefixed(std::span<const unsigned char> msg,
                           std::span<const unsigned char> sig,
                           std::span<const unsigned char> prefixed_pubkey)
{
    SchemeId id{};
    std::span<const unsigned char> raw;
    if (!DecodePubKey(prefixed_pubkey, id, raw)) {
        return false;
    }
    const SchemeInfo* info = SchemeFromId(id);
    return info && Verify(*info, msg, sig, raw);
}

} // namespace pq

#endif // BITCOIN_PQ_PQ_API_H
