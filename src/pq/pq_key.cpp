// Copyright (c) 2026-present The Bells Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <pq/pq_key.h>

#include <crypto/sha256.h>
#include <pq/pqhd_keygen.h>

QuantumKeyID QuantumPubKey::GetID() const
{
    uint256 hash;
    CSHA256().Write(m_bytes.data(), m_bytes.size()).Finalize(hash.begin());
    return QuantumKeyID{hash};
}

std::optional<QuantumKey> QuantumKey::FromKeyMaterial(pq::SchemeId scheme, std::span<const unsigned char, 64> key_material)
{
    const pq::SchemeInfo* info{pq::SchemeFromId(scheme)};
    if (!info) return std::nullopt;
    std::vector<uint8_t> raw_pubkey;
    QuantumKey key;
    if (!pq::KeyGenFromSeed(/*pqhd_version=*/1, scheme, key_material, raw_pubkey, key.m_secret)) return std::nullopt;
    std::vector<unsigned char> prefixed;
    if (!pq::EncodePubKey(scheme, raw_pubkey, prefixed)) return std::nullopt;
    key.m_pubkey = QuantumPubKey{prefixed};
    if (!key.m_pubkey.IsValid()) return std::nullopt;
    key.m_info = info;
    return key;
}

std::optional<QuantumKey> QuantumKey::FromSecret(const pq::SchemeInfo& info, std::span<const unsigned char> secret)
{
    if (!pq::IsSecretKeyEncodingValid(info, secret)) return std::nullopt;
    std::vector<unsigned char> raw_pubkey(info.pubkey_bytes);
    if (!pq::ComputePublicKeyFromSecret(info, secret, raw_pubkey)) return std::nullopt;
    std::vector<unsigned char> prefixed;
    if (!pq::EncodePubKey(info.id, raw_pubkey, prefixed)) return std::nullopt;
    QuantumKey key;
    key.m_pubkey = QuantumPubKey{prefixed};
    if (!key.m_pubkey.IsValid()) return std::nullopt;
    key.m_secret.assign(secret.begin(), secret.end());
    key.m_info = &info;
    return key;
}

bool QuantumKey::Sign(std::span<const unsigned char> msg, std::vector<unsigned char>& sig) const
{
    sig.clear();
    if (!m_info) return false;
    return pq::Sign(*m_info, msg, m_secret, sig);
}
