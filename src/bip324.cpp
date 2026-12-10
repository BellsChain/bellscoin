// Copyright (c) 2023-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bip324.h>

#include <chainparams.h>
#include <crypto/chacha20.h>
#include <crypto/chacha20poly1305.h>
#include <crypto/hkdf_sha256_32.h>
#include <crypto/sha256.h>
#include <key.h>
#include <pubkey.h>
#include <random.h>
#include <span.h>
#include <support/cleanse.h>
#include <uint256.h>

#include <algorithm>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <string>

BIP324Cipher::BIP324Cipher(const CKey& key, std::span<const std::byte> ent32) noexcept
    : m_key(key)
{
    m_our_pubkey = m_key.EllSwiftCreate(ent32);
}

BIP324Cipher::BIP324Cipher(const CKey& key, const EllSwiftPubKey& pubkey) noexcept :
    m_key(key), m_our_pubkey(pubkey) {}

void BIP324Cipher::Initialize(const EllSwiftPubKey& their_pubkey, bool initiator, bool self_decrypt) noexcept
{
    // Determine salt (fixed string + network magic bytes)
    const auto& message_header = Params().MessageStart();
    std::string salt = std::string{"bitcoin_v2_shared_secret"} + std::string(std::begin(message_header), std::end(message_header));

    // Perform ECDH to derive shared secret.
    ECDHSecret ecdh_secret = m_key.ComputeBIP324ECDHSecret(their_pubkey, m_our_pubkey, initiator);

    // Derive encryption keys from shared secret, and initialize stream ciphers and AEADs.
    bool side = (initiator != self_decrypt);
    CHKDF_HMAC_SHA256_L32 hkdf(UCharCast(ecdh_secret.data()), ecdh_secret.size(), salt);
    std::array<std::byte, 32> hkdf_32_okm;
    hkdf.Expand32("initiator_L", UCharCast(hkdf_32_okm.data()));
    (side ? m_send_l_cipher : m_recv_l_cipher).emplace(hkdf_32_okm, REKEY_INTERVAL);
    hkdf.Expand32("initiator_P", UCharCast(hkdf_32_okm.data()));
    (side ? m_send_p_cipher : m_recv_p_cipher).emplace(hkdf_32_okm, REKEY_INTERVAL);
    hkdf.Expand32("responder_L", UCharCast(hkdf_32_okm.data()));
    (side ? m_recv_l_cipher : m_send_l_cipher).emplace(hkdf_32_okm, REKEY_INTERVAL);
    hkdf.Expand32("responder_P", UCharCast(hkdf_32_okm.data()));
    (side ? m_recv_p_cipher : m_send_p_cipher).emplace(hkdf_32_okm, REKEY_INTERVAL);

    // Derive garbage terminators from shared secret.
    hkdf.Expand32("garbage_terminators", UCharCast(hkdf_32_okm.data()));
    std::copy(std::begin(hkdf_32_okm), std::begin(hkdf_32_okm) + GARBAGE_TERMINATOR_LEN,
        (initiator ? m_send_garbage_terminator : m_recv_garbage_terminator).begin());
    std::copy(std::end(hkdf_32_okm) - GARBAGE_TERMINATOR_LEN, std::end(hkdf_32_okm),
        (initiator ? m_recv_garbage_terminator : m_send_garbage_terminator).begin());

    // Derive session id from shared secret.
    hkdf.Expand32("session_id", UCharCast(m_session_id.data()));

    // Bells: one more secret, which only a hybrid upgrade of the keys uses (PrepareUpgrade).
    hkdf.Expand32("bells_pq_upgrade", UCharCast(m_upgrade_secret.data()));
    m_upgrade_secret_set = true;
    m_initiator_side = side;

    // Wipe all variables that contain information which could be used to re-derive encryption keys.
    memory_cleanse(ecdh_secret.data(), ecdh_secret.size());
    memory_cleanse(hkdf_32_okm.data(), sizeof(hkdf_32_okm));
    memory_cleanse(&hkdf, sizeof(hkdf));
    m_key = CKey();
}

void BIP324Cipher::PrepareUpgrade(std::span<const std::byte> kem_secret, std::span<const std::byte> kem_pubkey, std::span<const std::byte> kem_ciphertext) noexcept
{
    assert(m_upgrade_secret_set && !m_upgrade_keys && !m_send_upgraded && !m_recv_upgraded);
    assert(kem_secret.size() == 32);

    // The keys depend on both secrets, so they are safe as long as one of the two exchanges is.
    // The public key and the ciphertext are bound in as well, by their hash.
    std::array<std::byte, 32 + 32 + CSHA256::OUTPUT_SIZE> ikm;
    std::copy(m_upgrade_secret.begin(), m_upgrade_secret.end(), ikm.begin());
    std::copy(kem_secret.begin(), kem_secret.end(), ikm.begin() + 32);
    CSHA256().Write(UCharCast(kem_pubkey.data()), kem_pubkey.size()).Write(UCharCast(kem_ciphertext.data()), kem_ciphertext.size()).Finalize(UCharCast(ikm.data() + 64));

    const auto& message_header = Params().MessageStart();
    const std::string salt = std::string{"bells_v2_mlkem512_hybrid"} + std::string(std::begin(message_header), std::end(message_header));
    CHKDF_HMAC_SHA256_L32 hkdf(UCharCast(ikm.data()), ikm.size(), salt);

    UpgradeKeys& keys{m_upgrade_keys.emplace()};
    hkdf.Expand32("initiator_L", UCharCast((m_initiator_side ? keys.send_l : keys.recv_l).data()));
    hkdf.Expand32("initiator_P", UCharCast((m_initiator_side ? keys.send_p : keys.recv_p).data()));
    hkdf.Expand32("responder_L", UCharCast((m_initiator_side ? keys.recv_l : keys.send_l).data()));
    hkdf.Expand32("responder_P", UCharCast((m_initiator_side ? keys.recv_p : keys.send_p).data()));
    hkdf.Expand32("session_id", UCharCast(keys.session_id.data()));

    memory_cleanse(ikm.data(), ikm.size());
    memory_cleanse(&hkdf, sizeof(hkdf));
    memory_cleanse(m_upgrade_secret.data(), m_upgrade_secret.size());
    m_upgrade_secret_set = false;
}

void BIP324Cipher::UpgradeSend() noexcept
{
    assert(m_upgrade_keys && !m_send_upgraded);
    m_send_l_cipher.emplace(m_upgrade_keys->send_l, REKEY_INTERVAL);
    m_send_p_cipher.emplace(m_upgrade_keys->send_p, REKEY_INTERVAL);
    m_send_upgraded = true;
    FinishUpgrade();
}

void BIP324Cipher::UpgradeRecv() noexcept
{
    assert(m_upgrade_keys && !m_recv_upgraded);
    m_recv_l_cipher.emplace(m_upgrade_keys->recv_l, REKEY_INTERVAL);
    m_recv_p_cipher.emplace(m_upgrade_keys->recv_p, REKEY_INTERVAL);
    m_recv_upgraded = true;
    FinishUpgrade();
}

void BIP324Cipher::FinishUpgrade() noexcept
{
    if (!(m_send_upgraded && m_recv_upgraded)) return;
    m_session_id = m_upgrade_keys->session_id;
    memory_cleanse(&*m_upgrade_keys, sizeof(*m_upgrade_keys));
    m_upgrade_keys.reset();
}

void BIP324Cipher::DiscardUpgrade() noexcept
{
    assert(!m_send_upgraded && !m_recv_upgraded);
    memory_cleanse(m_upgrade_secret.data(), m_upgrade_secret.size());
    m_upgrade_secret_set = false;
    if (m_upgrade_keys) {
        memory_cleanse(&*m_upgrade_keys, sizeof(*m_upgrade_keys));
        m_upgrade_keys.reset();
    }
}

void BIP324Cipher::Encrypt(std::span<const std::byte> contents, std::span<const std::byte> aad, bool ignore, std::span<std::byte> output) noexcept
{
    assert(output.size() == contents.size() + EXPANSION);

    // Encrypt length.
    std::byte len[LENGTH_LEN];
    len[0] = std::byte{(uint8_t)(contents.size() & 0xFF)};
    len[1] = std::byte{(uint8_t)((contents.size() >> 8) & 0xFF)};
    len[2] = std::byte{(uint8_t)((contents.size() >> 16) & 0xFF)};
    m_send_l_cipher->Crypt(len, output.first(LENGTH_LEN));

    // Encrypt plaintext.
    std::byte header[HEADER_LEN] = {ignore ? IGNORE_BIT : std::byte{0}};
    m_send_p_cipher->Encrypt(header, contents, aad, output.subspan(LENGTH_LEN));
}

uint32_t BIP324Cipher::DecryptLength(std::span<const std::byte> input) noexcept
{
    assert(input.size() == LENGTH_LEN);

    std::byte buf[LENGTH_LEN];
    // Decrypt length
    m_recv_l_cipher->Crypt(input, buf);
    // Convert to number.
    return uint32_t(buf[0]) + (uint32_t(buf[1]) << 8) + (uint32_t(buf[2]) << 16);
}

bool BIP324Cipher::Decrypt(std::span<const std::byte> input, std::span<const std::byte> aad, bool& ignore, std::span<std::byte> contents) noexcept
{
    assert(input.size() + LENGTH_LEN == contents.size() + EXPANSION);

    std::byte header[HEADER_LEN];
    if (!m_recv_p_cipher->Decrypt(input, aad, header, contents)) return false;

    ignore = (header[0] & IGNORE_BIT) == IGNORE_BIT;
    return true;
}
