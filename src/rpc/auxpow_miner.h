// Copyright (c) 2018-2020 Daniel Kraft
// Copyright (c) 2026 The Bells developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_RPC_AUXPOW_MINER_H
#define BITCOIN_RPC_AUXPOW_MINER_H

#include <primitives/block.h>
#include <script/script.h>
#include <sync.h>
#include <uint256.h>

#include <cstdint>
#include <map>
#include <memory>
#include <string>

class ChainstateManager;
class CTxMemPool;
class UniValue;
namespace interfaces {
class Mining;
} // namespace interfaces
namespace node {
struct NodeContext;
} // namespace node

/**
 * The blocks handed out to merged miners by createauxblock, so that
 * submitauxblock finds the block a solved auxpow belongs to.
 *
 * A miner that asks again gets the same block, until the tip changes or, at
 * the earliest a minute after that block was built, the mempool does. Each
 * coinbase script has its own block and its own minute.
 * All blocks built on the current tip can be submitted.
 */
class AuxpowMiner
{
public:
    struct Work {
        std::shared_ptr<const CBlock> block;
        int height{0};
    };

    /** The block to work on for this coinbase script at the moment. */
    Work GetCurrentBlock(ChainstateManager& chainman, interfaces::Mining& mining, const CTxMemPool& mempool, const CScript& coinbase_script) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /** A block handed out before, by its hash in hex. Throws a JSONRPCError if there is none. */
    std::shared_ptr<const CBlock> LookupSavedBlock(const std::string& hash_hex) const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /** The result of createauxblock. */
    UniValue CreateAuxBlock(ChainstateManager& chainman, interfaces::Mining& mining, const CTxMemPool& mempool, const CScript& coinbase_script) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /**
     * The work of submitauxblock: attach the auxpow to the block handed out
     * with this hash and process it. Returns whether the block was accepted.
     */
    bool SubmitAuxBlock(ChainstateManager& chainman, const std::string& hash_hex, const std::string& auxpow_hex) const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

private:
    mutable Mutex m_mutex;
    //! Every block built on m_tip, by hash.
    std::map<uint256, Work> m_blocks GUARDED_BY(m_mutex);
    struct Current {
        Work work;
        //! State of the mempool before the block was built
        unsigned int transactions_updated{0};
        //! Time when the block was built
        int64_t time{0};
    };
    //! The latest block per coinbase script.
    std::map<CScript, Current> m_current GUARDED_BY(m_mutex);
    //! The block that the blocks above build on.
    uint256 m_tip GUARDED_BY(m_mutex);
};

/**
 * The work of the RPC createauxblock for this node. Throws a JSONRPCError if
 * the node is not in a state to hand out work.
 */
UniValue CreateAuxBlock(node::NodeContext& node, const CScript& coinbase_script);

/** The work of the RPC submitauxblock for this node. */
bool SubmitAuxBlock(node::NodeContext& node, const std::string& hash_hex, const std::string& auxpow_hex);

#endif // BITCOIN_RPC_AUXPOW_MINER_H
