// Copyright (c) 2018-2020 Daniel Kraft
// Copyright (c) 2026 The Bells developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <rpc/auxpow_miner.h>

#include <addresstype.h>
#include <arith_uint256.h>
#include <chain.h>
#include <chainparams.h>
#include <consensus/amount.h>
#include <interfaces/mining.h>
#include <node/miner.h>
#include <primitives/block.h>
#include <primitives/pureheader.h>
#include <script/script.h>
#include <test/util/setup_common.h>
#include <txmempool.h>
#include <uint256.h>
#include <univalue.h>
#include <util/check.h>
#include <util/time.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <chrono>
#include <memory>

using namespace std::chrono_literals;

BOOST_AUTO_TEST_SUITE(auxpow_miner_tests)

BOOST_FIXTURE_TEST_CASE(block_regeneration, TestChain100Setup)
{
    AuxpowMiner miner;
    ChainstateManager& chainman{*Assert(m_node.chainman)};
    CTxMemPool& mempool{*Assert(m_node.mempool)};
    auto mining{interfaces::MakeMining(m_node)};

    // Mock time controls the time that decides whether a block is built
    // again. The base time is such that the blocks of the fixture are fresh.
    const std::chrono::seconds base_time{WITH_LOCK(::cs_main, return chainman.ActiveTip()->GetMedianTimePast()) + 1};
    SetMockTime(base_time);

    const CScript script{GetScriptForDestination(PKHash(coinbaseKey.GetPubKey()))};
    const CScript other_script{CScript() << OP_TRUE};

    // A first block.
    const AuxpowMiner::Work work1{miner.GetCurrentBlock(chainman, *mining, mempool, script)};
    BOOST_REQUIRE(work1.block != nullptr);
    const uint256 hash1{work1.block->GetHash()};
    const CBlockIndex* const tip1{WITH_LOCK(::cs_main, return chainman.ActiveTip())};
    BOOST_CHECK_EQUAL(work1.height, tip1->nHeight + 1);
    BOOST_CHECK(work1.block->hashPrevBlock == tip1->GetBlockHash());
    BOOST_CHECK(work1.block->IsAuxpow());
    BOOST_CHECK(!work1.block->auxpow);
    BOOST_CHECK_EQUAL(work1.block->GetChainId(), Params().GetConsensus().nAuxpowChainId);
    BOOST_REQUIRE_EQUAL(work1.block->vtx.size(), 1U);
    BOOST_CHECK(work1.block->vtx[0]->vout[0].scriptPubKey == script);

    // The same block again, also when the clock has advanced, as there are
    // no new transactions.
    SetMockTime(base_time + 100s);
    AuxpowMiner::Work work{miner.GetCurrentBlock(chainman, *mining, mempool, script)};
    BOOST_CHECK(work.block == work1.block && work.block->GetHash() == hash1);

    // Another script gets another block, and both stay available.
    const AuxpowMiner::Work work_other{miner.GetCurrentBlock(chainman, *mining, mempool, other_script)};
    BOOST_CHECK(work_other.block->GetHash() != hash1);
    BOOST_CHECK(work_other.block->vtx[0]->vout[0].scriptPubKey == other_script);
    BOOST_CHECK(miner.GetCurrentBlock(chainman, *mining, mempool, script).block == work1.block);
    BOOST_CHECK(miner.GetCurrentBlock(chainman, *mining, mempool, other_script).block == work_other.block);
    BOOST_CHECK(miner.LookupSavedBlock(hash1.GetHex()) == work1.block);
    BOOST_CHECK(miner.LookupSavedBlock(work_other.block->GetHash().GetHex()) == work_other.block);

    // After a new tip there is a new block, and the old ones are gone.
    CreateAndProcessBlock({}, script);
    const AuxpowMiner::Work work2{miner.GetCurrentBlock(chainman, *mining, mempool, script)};
    BOOST_REQUIRE(work2.block != nullptr);
    const uint256 hash2{work2.block->GetHash()};
    BOOST_CHECK(hash2 != hash1);
    BOOST_CHECK_EQUAL(work2.height, work1.height + 1);
    BOOST_CHECK_THROW(miner.LookupSavedBlock(hash1.GetHex()), UniValue);
    BOOST_CHECK_THROW(miner.LookupSavedBlock(work_other.block->GetHash().GetHex()), UniValue);
    BOOST_CHECK(miner.LookupSavedBlock(hash2.GetHex()) == work2.block);

    // A new transaction in the mempool.
    const unsigned int updated_before{mempool.GetTransactionsUpdated()};
    const CMutableTransaction tx{CreateValidMempoolTransaction(m_coinbase_txns[0], /*input_vout=*/0, /*input_height=*/1, coinbaseKey, script, m_coinbase_txns[0]->vout[0].nValue - 10000, /*submit=*/true)};
    BOOST_REQUIRE_EQUAL(mempool.size(), 1U);
    BOOST_CHECK(mempool.GetTransactionsUpdated() != updated_before);

    // Still the block from before, for a minute after it was built.
    SetMockTime(base_time + 160s);
    work = miner.GetCurrentBlock(chainman, *mining, mempool, script);
    BOOST_CHECK(work.block == work2.block && work.block->GetHash() == hash2);

    // Then a new block with the transaction. The earlier one on the same
    // tip can still be submitted.
    SetMockTime(base_time + 161s);
    const AuxpowMiner::Work work3{miner.GetCurrentBlock(chainman, *mining, mempool, script)};
    BOOST_CHECK(work3.block != work2.block && work3.block->GetHash() != hash2);
    BOOST_CHECK_EQUAL(work3.height, work2.height);
    BOOST_REQUIRE_EQUAL(work3.block->vtx.size(), 2U);
    BOOST_CHECK(work3.block->vtx[1]->GetHash() == tx.GetHash());
    BOOST_CHECK(miner.LookupSavedBlock(hash2.GetHex()) == work2.block);
    BOOST_CHECK(miner.LookupSavedBlock(work3.block->GetHash().GetHex()) == work3.block);

    // And that one is kept while nothing changes.
    SetMockTime(base_time + 1000s);
    BOOST_CHECK(miner.GetCurrentBlock(chainman, *mining, mempool, script).block == work3.block);

    SetMockTime(0s);
}

BOOST_FIXTURE_TEST_CASE(create_and_lookup_block, TestChain100Setup)
{
    AuxpowMiner miner;
    ChainstateManager& chainman{*Assert(m_node.chainman)};
    CTxMemPool& mempool{*Assert(m_node.mempool)};
    auto mining{interfaces::MakeMining(m_node)};
    const CScript script{CScript() << OP_TRUE};

    const AuxpowMiner::Work work{miner.GetCurrentBlock(chainman, *mining, mempool, script)};
    BOOST_REQUIRE(work.block != nullptr);
    BOOST_CHECK(miner.LookupSavedBlock(work.block->GetHash().GetHex()) == work.block);
    BOOST_CHECK_THROW(miner.LookupSavedBlock("foobar"), UniValue);
    BOOST_CHECK_THROW(miner.LookupSavedBlock(""), UniValue);
    BOOST_CHECK_THROW(miner.LookupSavedBlock(uint256::ZERO.GetHex()), UniValue);

    // What createauxblock returns for it.
    const UniValue result{miner.CreateAuxBlock(chainman, *mining, mempool, script)};
    BOOST_CHECK_EQUAL(result["hash"].get_str(), work.block->GetHash().GetHex());
    BOOST_CHECK_EQUAL(result["chainid"].getInt<int>(), Params().GetConsensus().nAuxpowChainId);
    BOOST_CHECK_EQUAL(result["previousblockhash"].get_str(), work.block->hashPrevBlock.GetHex());
    BOOST_CHECK_EQUAL(result["coinbasevalue"].getInt<CAmount>(), work.block->vtx[0]->vout[0].nValue);
    BOOST_CHECK_EQUAL(result["bits"].get_str(), strprintf("%08x", work.block->nBits));
    BOOST_CHECK_EQUAL(result["height"].getInt<int>(), 101);

    // "_target" holds the bytes of the target, least significant first.
    arith_uint256 target;
    target.SetCompact(work.block->nBits);
    const uint256 target_bytes{ArithToUint256(target)};
    BOOST_CHECK_EQUAL(result["_target"].get_str(), HexStr(target_bytes));
    BOOST_CHECK(result["_target"].get_str() != target_bytes.GetHex());
}

BOOST_AUTO_TEST_SUITE_END()
