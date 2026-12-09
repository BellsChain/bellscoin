// Copyright (c) 2026-present The Tidecoin developers
// Copyright (c) 2026-present The Bells Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#ifndef BITCOIN_PQ_PQHD_PARAMS_H
#define BITCOIN_PQ_PQHD_PARAMS_H

#include <cstdint>

/**
 * The fixed numbers of a PQ key path:
 *
 *     m / purpose' / coin_type' / scheme' / account' / change' / index'
 *
 * Every step is hardened. scheme is the prefix byte of the signature scheme (7 to 11).
 */
namespace pqhd {

/** PQ keys of addresses that need one PQ signature (address type "quantum"). */
constexpr uint32_t PURPOSE_QUANTUM{10002};
/** PQ keys of addresses that need a PQ signature and an elliptic-curve signature
 *  (address type "quantum-hybrid"). A purpose of their own, so that no key is used
 *  by both kinds of address. */
constexpr uint32_t PURPOSE_QUANTUM_HYBRID{10003};

constexpr bool IsKnownPurpose(uint32_t purpose)
{
    return purpose == PURPOSE_QUANTUM || purpose == PURPOSE_QUANTUM_HYBRID;
}

/** The number of Bells in SLIP-0044. */
constexpr uint32_t COIN_TYPE_MAIN{762};
/** Every test network. */
constexpr uint32_t COIN_TYPE_TEST{1};

constexpr bool IsKnownCoinType(uint32_t coin_type)
{
    return coin_type == COIN_TYPE_MAIN || coin_type == COIN_TYPE_TEST;
}

} // namespace pqhd

#endif // BITCOIN_PQ_PQHD_PARAMS_H
