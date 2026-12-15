// Copyright (c) 2026-present The Bells Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_WALLET_QUANTUM_H
#define BITCOIN_WALLET_QUANTUM_H

#include <addresstype.h>
#include <outputtype.h>
#include <pq/pq_scheme.h>
#include <pubkey.h>
#include <uint256.h>
#include <util/translation.h>
#include <wallet/walletutil.h>

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace wallet {

/** The PQ scheme of the descriptors that a wallet creates when no scheme is asked for. */
inline constexpr uint8_t DEFAULT_QUANTUM_SCHEME{pq::kSchemePrefixMLDSA44};

//! Facts about the backup before the wallet catches up or adds missing keys.
struct QuantumRestoreInfo {
    bool has_quantum{false};
    bool encrypted{false};
    std::optional<int> height;
    bool pruned{false};

    void AppendWarnings(std::vector<bilingual_str>& warnings) const;
};

//! The reason why no address of a post-quantum address type is given before the deployment quantum_bells is active.
bilingual_str QuantumNotActiveError();

//! The reason why the wallet pays to no post-quantum address before the deployment quantum_bells is active.
bilingual_str QuantumPaymentNotActiveError();

//! Whether a destination is an address of the post-quantum output type.
bool IsQuantumDestination(const CTxDestination& dest);

/** The name of a PQ scheme as the wallet writes it: "falcon-512", "ml-dsa-44", ... */
std::string QuantumSchemeName(uint8_t scheme_prefix);

/** The names of all PQ schemes, for help texts and error messages. */
std::string FormatAllQuantumSchemes();

/**
 * The prefix byte of a PQ scheme from its name or from its number.
 * Upper and lower case are the same, and '-', '_' and ' ' are ignored:
 * "falcon-512", "Falcon-512" and "falcon512" name one scheme, as does "7".
 */
std::optional<uint8_t> ParseQuantumScheme(std::string_view text);

//! The descriptor that the wallet creates for a PQ address type. Account 0.
//!
//!   quantum:        qsh(pk(pqhd(SEEDID)/10002h/COINh/SCHEMEh/0h/CHANGEh/*h))
//!   quantum-hybrid: qsh(and(XPUB/10003h/COINh/0h/CHANGE/*,pqhd(SEEDID)/10003h/COINh/SCHEMEh/0h/CHANGEh/*h))
//!
//! COIN is 762 on the main network and 1 on test networks. master_key is the
//! HD key of the wallet; it is used for quantum-hybrid only.
WalletDescriptor GenerateQuantumWalletDescriptor(const uint256& seed_id, uint8_t scheme_prefix, OutputType type, bool internal, const CExtPubKey* master_key);

} // namespace wallet

#endif // BITCOIN_WALLET_QUANTUM_H
