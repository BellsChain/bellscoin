// Copyright (c) 2018-2020 Daniel Kraft
// Copyright (c) 2026 The Bells developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <rpc/auxpow_miner.h>

#include <arith_uint256.h>
#include <auxpow.h>
#include <chain.h>
#include <consensus/merkle.h>
#include <chainparams.h>
#include <common/system.h>
#include <interfaces/mining.h>
#include <net.h>
#include <node/blockstorage.h>
#include <primitives/transaction.h>
#include <rpc/protocol.h>
#include <rpc/request.h>
#include <streams.h>
#include <tinyformat.h>
#include <txmempool.h>
#include <univalue.h>
#include <util/check.h>
#include <util/strencodings.h>
#include <util/time.h>
#include <validation.h>

#include <stdexcept>
#include <utility>
#include <vector>

AuxpowMiner::Work AuxpowMiner::GetCurrentBlock(ChainstateManager& chainman, interfaces::Mining& mining, const CTxMemPool& mempool, const CScript& coinbase_script)
{
    LOCK(m_mutex);

    uint256 tip{WITH_LOCK(::cs_main, return chainman.ActiveTip()->GetBlockHash())};
    if (tip != m_tip) {
        // Blocks built on another tip are obsolete.
        m_blocks.clear();
        m_current.clear();
        m_tip = tip;
    }

    // Read before the block is built: a transaction that comes in while the
    // block is built may not be in it, and has to count as a change.
    const unsigned int transactions_updated{mempool.GetTransactionsUpdated()};
    const auto current{m_current.find(coinbase_script)};
    if (current != m_current.end() &&
        (transactions_updated == current->second.transactions_updated || GetTime() - current->second.time <= 60)) {
        return current->second.work;
    }

    auto block_template{mining.createNewBlock({.coinbase_output_script = coinbase_script}, /*cooldown=*/false)};
    CHECK_NONFATAL(block_template);
    CBlock block{block_template->getBlock()};

    if (block.hashPrevBlock != m_tip) {
        // The tip changed since it was read above.
        m_blocks.clear();
        m_current.clear();
        m_tip = block.hashPrevBlock;
    }

    block.hashMerkleRoot = BlockMerkleRoot(block);
    block.SetAuxpowVersion(true);

    Work work;
    work.height = WITH_LOCK(::cs_main, return CHECK_NONFATAL(chainman.m_blockman.LookupBlockIndex(block.hashPrevBlock))->nHeight + 1);
    work.block = std::make_shared<const CBlock>(std::move(block));
    m_blocks[work.block->GetHash()] = work;
    m_current[coinbase_script] = {.work = work, .transactions_updated = transactions_updated, .time = GetTime()};
    return work;
}

std::shared_ptr<const CBlock> AuxpowMiner::LookupSavedBlock(const std::string& hash_hex) const
{
    LOCK(m_mutex);
    const auto hash{uint256::FromHex(hash_hex)};
    const auto it{hash ? m_blocks.find(*hash) : m_blocks.end()};
    if (it == m_blocks.end()) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "block hash unknown");
    }
    return it->second.block;
}

UniValue AuxpowMiner::CreateAuxBlock(ChainstateManager& chainman, interfaces::Mining& mining, const CTxMemPool& mempool, const CScript& coinbase_script)
{
    const Work work{GetCurrentBlock(chainman, mining, mempool, coinbase_script)};
    const CBlock& block{*work.block};

    arith_uint256 target;
    bool negative, overflow;
    target.SetCompact(block.nBits, &negative, &overflow);
    if (negative || overflow || target == 0) {
        throw std::runtime_error("invalid difficulty bits in block");
    }

    UniValue result(UniValue::VOBJ);
    result.pushKV("hash", block.GetHash().GetHex());
    result.pushKV("chainid", block.GetChainId());
    result.pushKV("previousblockhash", block.hashPrevBlock.GetHex());
    result.pushKV("coinbasevalue", static_cast<int64_t>(block.vtx[0]->vout[0].nValue));
    result.pushKV("bits", strprintf("%08x", block.nBits));
    result.pushKV("height", work.height);
    // The bytes of the target, least significant first.
    result.pushKV("_target", HexStr(ArithToUint256(target)));
    return result;
}

bool AuxpowMiner::SubmitAuxBlock(ChainstateManager& chainman, const std::string& hash_hex, const std::string& auxpow_hex) const
{
    const std::shared_ptr<const CBlock> saved{LookupSavedBlock(hash_hex)};
    auto block{std::make_shared<CBlock>(*saved)};

    const std::vector<unsigned char> data{ParseHex(auxpow_hex)};
    DataStream stream{data};
    auto auxpow{std::make_unique<CAuxPow>()};
    stream >> TX_WITH_WITNESS(*auxpow);

    block->SetAuxpow(std::move(auxpow));
    CHECK_NONFATAL(block->GetHash() == saved->GetHash());

    return chainman.ProcessNewBlock(block, /*force_processing=*/true, /*min_pow_checked=*/true, /*new_block=*/nullptr);
}
