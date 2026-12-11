// Copyright (c) 2020-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_RPC_MINING_H
#define BITCOIN_RPC_MINING_H

#include <cstdint>
#include <string>

class CScript;
class UniValue;
namespace node {
struct NodeContext;
} // namespace node

/** Default max iterations to try in RPC generatetodescriptor, generatetoaddress, and generateblock. */
inline constexpr uint64_t DEFAULT_MAX_TRIES{1'000'000};

/**
 * The work of the RPC createauxblock for this node. Throws a JSONRPCError if
 * the node is not in a state to hand out work.
 */
UniValue CreateAuxBlock(node::NodeContext& node, const CScript& coinbase_script);

/** The work of the RPC submitauxblock for this node. */
bool SubmitAuxBlock(node::NodeContext& node, const std::string& hash_hex, const std::string& auxpow_hex);

#endif // BITCOIN_RPC_MINING_H
