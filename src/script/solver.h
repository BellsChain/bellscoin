// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// The Solver functions are used by policy and the wallet, but not consensus.

#ifndef BITCOIN_SCRIPT_SOLVER_H
#define BITCOIN_SCRIPT_SOLVER_H

#include <attributes.h>
#include <script/script.h>

#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

class CPubKey;

enum class TxoutType {
    NONSTANDARD,
    // 'standard' transaction types:
    ANCHOR, //!< anyone can spend script
    PUBKEY,
    PUBKEYHASH,
    SCRIPTHASH,
    MULTISIG,
    NULL_DATA, //!< unspendable OP_RETURN script that carries data
    WITNESS_V0_SCRIPTHASH,
    WITNESS_V0_KEYHASH,
    WITNESS_V1_TAPROOT,
    TX_BARE_DEFAULT_CHECK_TEMPLATE_VERIFY_HASH, //!< Bells: a 32 byte push and OP_CHECKTEMPLATEVERIFY
    WITNESS_V2_SCRIPTHASH, //!< Bells: the PQ output type, witness version 2 with the SHA256 of a script
    WITNESS_UNKNOWN, //!< Only for Witness versions not already defined above
};

/** Get the name of a TxoutType as a string */
std::string GetTxnOutputType(TxoutType t);

constexpr bool IsPushdataOp(opcodetype opcode)
{
    return opcode > OP_FALSE && opcode <= OP_PUSHDATA4;
}

/**
 * Parse a scriptPubKey and identify script type for standard scripts. If
 * successful, returns script type and parsed pubkeys or hashes, depending on
 * the type. For example, for a P2SH script, vSolutionsRet will contain the
 * script hash, for P2PKH it will contain the key hash, etc.
 *
 * @param[in]   scriptPubKey   Script to parse
 * @param[out]  vSolutionsRet  Vector of parsed pubkeys and hashes
 * @return                     The script type. TxoutType::NONSTANDARD represents a failed solve.
 */
TxoutType Solver(const CScript& scriptPubKey, std::vector<std::vector<unsigned char>>& vSolutionsRet);

/** Generate a P2PK script for the given pubkey. */
CScript GetScriptForRawPubKey(const CPubKey& pubkey);

/** Determine if script is a "multi_a" script. Returns (threshold, keyspans) if so, and nullopt otherwise.
 *  The keyspans refer to bytes in the passed script. */
std::optional<std::pair<int, std::vector<std::span<const unsigned char>>>> MatchMultiA(const CScript& script LIFETIMEBOUND);

/** The forms of a PQ script (the script behind a witness version 2 output) that the wallet can sign. */
enum class QuantumScriptType {
    NONSTANDARD,
    //! `<key> OP_CHECKSIG`, or several keys that all sign: `<key> OP_CHECKSIGVERIFY ... <key> OP_CHECKSIG`
    ALL_OF,
    //! `m <key> ... <key> n OP_CHECKMULTISIG`
    MULTISIG,
};

struct QuantumScriptTemplate {
    QuantumScriptType type{QuantumScriptType::NONSTANDARD};
    //! Number of signatures. With ALL_OF the number of keys.
    unsigned int required{0};
    //! The keys in the order of the script. Each is a PQ key with its prefix, a 33-byte ECDSA key or a 32-byte Schnorr key.
    std::vector<std::vector<unsigned char>> keys;
};

/** Recognise a PQ script. At most 20 keys; no key of a reserved or forbidden form. */
QuantumScriptTemplate SolveQuantumScript(const CScript& script);

/** Generate a multisig script. */
CScript GetScriptForMultisig(int nRequired, const std::vector<CPubKey>& keys);

#endif // BITCOIN_SCRIPT_SOLVER_H
