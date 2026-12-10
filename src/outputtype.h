// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_OUTPUTTYPE_H
#define BITCOIN_OUTPUTTYPE_H

#include <addresstype.h>
#include <script/signingprovider.h>

#include <array>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

enum class OutputType {
    LEGACY,
    P2SH_SEGWIT,
    BECH32,
    BECH32M,
    UNKNOWN,
    // Bells: the address types of the PQ output type. They stand after UNKNOWN
    // because the wallet database stores these numbers.
    QUANTUM,        //!< every key is a PQ key
    QUANTUM_HYBRID, //!< PQ keys together with secp256k1 keys
};

inline constexpr auto OUTPUT_TYPES = std::array{
    OutputType::LEGACY,
    OutputType::P2SH_SEGWIT,
    OutputType::BECH32,
    OutputType::BECH32M,
};

/** Bells: the address types of the PQ output type. A wallet has keys for them only
 *  after they were created or imported, so they are not in OUTPUT_TYPES. */
inline constexpr auto QUANTUM_OUTPUT_TYPES = std::array{
    OutputType::QUANTUM,
    OutputType::QUANTUM_HYBRID,
};

inline constexpr auto ALL_OUTPUT_TYPES = std::array{
    OutputType::LEGACY,
    OutputType::P2SH_SEGWIT,
    OutputType::BECH32,
    OutputType::BECH32M,
    OutputType::QUANTUM,
    OutputType::QUANTUM_HYBRID,
};

inline constexpr bool IsQuantumOutputType(OutputType type)
{
    return type == OutputType::QUANTUM || type == OutputType::QUANTUM_HYBRID;
}

std::optional<OutputType> ParseOutputType(std::string_view str);
const std::string& FormatOutputType(OutputType type);
/** The names of ALL_OUTPUT_TYPES. */
std::string FormatAllOutputTypes();
/** The names of OUTPUT_TYPES: the types that every new wallet has keys for. */
std::string FormatDefaultOutputTypes();

/**
 * Get a destination of the requested type (if possible) to the specified script.
 * This function will automatically add the script (and any other
 * necessary scripts) to the keystore.
 */
CTxDestination AddAndGetDestinationForScript(FlatSigningProvider& keystore, const CScript& script, OutputType);

/** Get the OutputType for a CTxDestination */
std::optional<OutputType> OutputTypeFromDestination(const CTxDestination& dest);

#endif // BITCOIN_OUTPUTTYPE_H
