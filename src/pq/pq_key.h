// Copyright (c) 2026-present The Bells Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#ifndef BITCOIN_PQ_PQ_KEY_H
#define BITCOIN_PQ_PQ_KEY_H

#include <pq/pq_api.h>
#include <pq/pq_scheme.h>
#include <uint256.h>
#include <util/hash_type.h>

#include <compare>
#include <optional>
#include <span>
#include <vector>

/** The SHA256 of a PQ public key with its prefix byte. Names the key in key stores. */
class QuantumKeyID : public BaseHash<uint256>
{
public:
    QuantumKeyID() : BaseHash() {}
    explicit QuantumKeyID(const uint256& in) : BaseHash(in) {}
};

/** A PQ public key as it stands in a script: the prefix byte of its scheme, then the key. */
class QuantumPubKey
{
    std::vector<unsigned char> m_bytes;

public:
    QuantumPubKey() = default;
    explicit QuantumPubKey(std::span<const unsigned char> prefixed) : m_bytes(prefixed.begin(), prefixed.end()) {}

    /** A known prefix, the length of that scheme, and a key that the scheme accepts. */
    bool IsValid() const { return pq::IsValidPubKey(m_bytes); }
    /** The scheme of a valid key, nullptr otherwise. */
    const pq::SchemeInfo* Scheme() const { return IsValid() ? pq::SchemeFromPrefix(m_bytes[0]) : nullptr; }
    const std::vector<unsigned char>& Bytes() const { return m_bytes; }
    QuantumKeyID GetID() const;

    friend bool operator==(const QuantumPubKey& a, const QuantumPubKey& b) { return a.m_bytes == b.m_bytes; }
    friend std::strong_ordering operator<=>(const QuantumPubKey& a, const QuantumPubKey& b) { return a.m_bytes <=> b.m_bytes; }
};

/** A PQ secret key with its public key. The secret is kept in locked memory. */
class QuantumKey
{
    const pq::SchemeInfo* m_info{nullptr};
    pq::SecureKeyBytes m_secret;
    QuantumPubKey m_pubkey;

public:
    QuantumKey() = default;

    /** The key of one path of the wallet: scheme and 64 bytes of key material (pqhd::DeriveLeafMaterialV1). */
    static std::optional<QuantumKey> FromKeyMaterial(pq::SchemeId scheme, std::span<const unsigned char, 64> key_material);
    /** From the secret key bytes of a scheme, without a prefix. The public key is computed from them. */
    static std::optional<QuantumKey> FromSecret(const pq::SchemeInfo& info, std::span<const unsigned char> secret);

    bool IsValid() const { return m_info != nullptr; }
    const pq::SchemeInfo* Scheme() const { return m_info; }
    const QuantumPubKey& GetPubKey() const { return m_pubkey; }
    const pq::SecureKeyBytes& Secret() const { return m_secret; }

    /** Sign msg. The signature has no hash type byte. */
    bool Sign(std::span<const unsigned char> msg, std::vector<unsigned char>& sig) const;
};

#endif // BITCOIN_PQ_PQ_KEY_H
