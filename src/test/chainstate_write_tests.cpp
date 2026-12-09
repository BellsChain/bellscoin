// Copyright (c) The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <coins.h>
#include <dbwrapper.h>
#include <node/blockstorage.h>
#include <test/util/logging.h>
#include <test/util/setup_common.h>
#include <test/util/time.h>
#include <txdb.h>
#include <util/fs.h>
#include <validation.h>
#include <validationinterface.h>

#include <boost/test/unit_test.hpp>

#include <cstdlib>

using kernel::ChainstateRole;

// Taken from validation.cpp
static constexpr auto DATABASE_WRITE_INTERVAL_MIN{50min};
static constexpr auto DATABASE_WRITE_INTERVAL_MAX{70min};

BOOST_AUTO_TEST_SUITE(chainstate_write_tests)

BOOST_FIXTURE_TEST_CASE(chainstate_write_interval, TestingSetup)
{
    struct TestSubscriber final : CValidationInterface {
        bool m_did_flush{false};
        void ChainStateFlushed(const ChainstateRole&, const CBlockLocator&) override
        {
            m_did_flush = true;
        }
    };

    const auto sub{std::make_shared<TestSubscriber>()};
    m_node.validation_signals->RegisterSharedValidationInterface(sub);
    auto& chainstate{Assert(m_node.chainman)->ActiveChainstate()};
    BlockValidationState state_dummy{};
    FakeNodeClock clock{};

    // The first periodic flush sets m_next_write and does not flush
    chainstate.FlushStateToDisk(state_dummy, FlushStateMode::PERIODIC);
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    BOOST_CHECK(!sub->m_did_flush);

    // The periodic flush interval is between 50 and 70 minutes (inclusive)
    clock += DATABASE_WRITE_INTERVAL_MIN - 1min;
    chainstate.FlushStateToDisk(state_dummy, FlushStateMode::PERIODIC);
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    BOOST_CHECK(!sub->m_did_flush);

    clock += DATABASE_WRITE_INTERVAL_MAX;
    chainstate.FlushStateToDisk(state_dummy, FlushStateMode::PERIODIC);
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    BOOST_CHECK(sub->m_did_flush);
}

// Test that we do PERIODIC flushes inside ActivateBestChain.
// This is necessary for reindex-chainstate to be able to periodically flush
// before reaching chain tip.
BOOST_FIXTURE_TEST_CASE(write_during_multiblock_activation, TestChain100Setup)
{
    struct TestSubscriber final : CValidationInterface
    {
        const CBlockIndex* m_tip{nullptr};
        const CBlockIndex* m_flushed_at_block{nullptr};
        void ChainStateFlushed(const ChainstateRole&, const CBlockLocator&) override
        {
            m_flushed_at_block = m_tip;
        }
        void UpdatedBlockTip(const CBlockIndex* block_index, const CBlockIndex*, bool) override {
            m_tip = block_index;
        }
    };

    auto& chainstate{Assert(m_node.chainman)->ActiveChainstate()};
    BlockValidationState state_dummy{};

    // Pop two blocks from the tip
    const CBlockIndex* tip{chainstate.m_chain.Tip()};
    CBlockIndex* second_from_tip{tip->pprev};

    {
        LOCK2(m_node.chainman->GetMutex(), chainstate.MempoolMutex());
        chainstate.DisconnectTip(state_dummy, nullptr);
        chainstate.DisconnectTip(state_dummy, nullptr);
    }

    BOOST_CHECK_EQUAL(second_from_tip->pprev, chainstate.m_chain.Tip());

    // Set m_next_write to current time
    chainstate.FlushStateToDisk(state_dummy, FlushStateMode::FORCE_FLUSH);
    BOOST_CHECK_EQUAL(WITH_LOCK(::cs_main, return chainstate.GetLastFlushedBlock()), second_from_tip->pprev);
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    // The periodic flush interval is between 50 and 70 minutes (inclusive)
    // The next call to a PERIODIC write will flush
    m_clock += DATABASE_WRITE_INTERVAL_MAX;

    const auto sub{std::make_shared<TestSubscriber>()};
    m_node.validation_signals->RegisterSharedValidationInterface(sub);

    // ActivateBestChain back to tip
    chainstate.ActivateBestChain(state_dummy, nullptr);
    BOOST_CHECK_EQUAL(tip, chainstate.m_chain.Tip());
    // Check that we flushed inside ActivateBestChain while we were at the
    // second block from tip, since FlushStateToDisk is called with PERIODIC
    // inside the outer loop.
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    BOOST_CHECK_EQUAL(sub->m_flushed_at_block, second_from_tip);
    BOOST_CHECK_EQUAL(WITH_LOCK(::cs_main, return chainstate.GetLastFlushedBlock()), second_from_tip);
}

BOOST_FIXTURE_TEST_CASE(chainstate_flush_failure_boundary, TestChain100Setup)
{
    auto inject_file_open_failure{[](const fs::path& file) { Assert(fs::remove(file)); Assert(fs::create_directory(file)); }};
    auto& chainstate{Assert(m_node.chainman)->ActiveChainstate()};
    BlockValidationState state{};

    BOOST_REQUIRE(chainstate.FlushStateToDisk(state, FlushStateMode::FORCE_FLUSH) && state.IsValid());
    auto* old_flushed{WITH_LOCK(::cs_main, return chainstate.GetLastFlushedBlock())};

    mineBlocks(1);
    auto* new_tip{WITH_LOCK(::cs_main, return chainstate.m_chain.Tip())};
    BOOST_REQUIRE_NE(old_flushed, new_tip);
    inject_file_open_failure(WITH_LOCK(::cs_main, return chainstate.m_blockman.GetBlockPosFilename(new_tip->GetBlockPos())));

    ASSERT_DEBUG_LOG("Flushing block file to disk failed");
    bool flushed{chainstate.FlushStateToDisk(state, FlushStateMode::FORCE_FLUSH)};
    BOOST_CHECK_EQUAL(m_node.exit_status.load(), EXIT_FAILURE);
    BOOST_CHECK(!flushed && state.IsError());
    BOOST_CHECK_EQUAL(WITH_LOCK(::cs_main, return chainstate.GetLastFlushedBlock()), old_flushed);
    BOOST_CHECK(WITH_LOCK(::cs_main, return chainstate.CoinsDB().GetBestBlock()) == old_flushed->GetBlockHash());
    node::CBlockFileInfo file_info;
    BOOST_REQUIRE(WITH_LOCK(::cs_main, return chainstate.m_blockman.m_block_tree_db->ReadBlockFileInfo(new_tip->nFile, file_info)));
    BOOST_CHECK_EQUAL(file_info.nHeightLast, old_flushed->nHeight);
}

namespace {
//! A coins database whose write fails the way a write to disk does: BatchWrite of the real
//! database takes the entries from the cache one by one and writes them in batches, so when a
//! batch cannot be written the cache has given up entries that are not on disk.
struct FailingCoinsWrite final : CCoinsViewBacked {
    using CCoinsViewBacked::CCoinsViewBacked;

    void BatchWrite(CoinsViewCacheCursor& cursor, const uint256&) override
    {
        for (auto it{cursor.Begin()}; it != cursor.End(); it = cursor.NextAndMaybeErase(*it)) {}
        throw dbwrapper_error("injected write failure");
    }
};
} // namespace

BOOST_FIXTURE_TEST_CASE(chainstate_write_failure_is_not_retried, TestChain100Setup)
{
    auto& chainstate{Assert(m_node.chainman)->ActiveChainstate()};
    BlockValidationState state{};
    BOOST_REQUIRE(chainstate.FlushStateToDisk(state, FlushStateMode::FORCE_FLUSH) && state.IsValid());
    const uint256 written_tip{WITH_LOCK(::cs_main, return chainstate.CoinsDB().GetBestBlock())};

    // A block that spends a coin and makes new ones
    const COutPoint spent{m_coinbase_txns[0]->GetHash(), 0};
    const CMutableTransaction spend{CreateValidMempoolTransaction(m_coinbase_txns[0], /*input_vout=*/0, /*input_height=*/1, coinbaseKey,
                                                                  GetScriptForRawPubKey(coinbaseKey.GetPubKey()), /*output_amount=*/1 * COIN, /*submit=*/false)};
    const CBlock block{CreateAndProcessBlock({spend}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()))};
    const uint256 new_tip{WITH_LOCK(::cs_main, return chainstate.m_chain.Tip()->GetBlockHash())};
    BOOST_REQUIRE(new_tip == block.GetHash());
    BOOST_REQUIRE(new_tip != written_tip);
    const COutPoint created{spend.GetHash(), 0};
    {
        LOCK(::cs_main);
        BOOST_REQUIRE(!chainstate.CoinsTip().HaveCoin(spent));
        BOOST_REQUIRE(chainstate.CoinsTip().HaveCoin(created));
        BOOST_REQUIRE(chainstate.CoinsDB().GetBestBlock() == written_tip);
    }

    // The write that keeps the cache fails
    {
        LOCK(::cs_main);
        FailingCoinsWrite failing{&chainstate.CoinsErrorCatcher()};
        chainstate.CoinsTip().SetBackend(failing);
        ASSERT_DEBUG_LOG("System error while flushing: injected write failure");
        BOOST_CHECK(!chainstate.FlushStateToDisk(state, FlushStateMode::FORCE_SYNC));
        chainstate.CoinsTip().SetBackend(chainstate.CoinsErrorCatcher());
    }
    BOOST_CHECK(state.IsError());
    BOOST_CHECK_EQUAL(m_node.exit_status.load(), EXIT_FAILURE);

    // The node stops after that, and writes its state on the way. The database works again, but
    // the cache no longer has everything that was not written: the coins of the new block must
    // not be marked as written.
    {
        ASSERT_DEBUG_LOG("Failed to force flush state");
        chainstate.ForceFlushStateToDisk();
    }
    LOCK(::cs_main);
    const bool marked_as_written{chainstate.CoinsDB().GetBestBlock() == new_tip};
    BOOST_CHECK(!marked_as_written);
    BOOST_CHECK(chainstate.CoinsDB().GetBestBlock() == written_tip);
    // What the database has belongs to the block it names
    BOOST_CHECK_EQUAL(chainstate.CoinsDB().HaveCoin(spent), !marked_as_written);
    BOOST_CHECK_EQUAL(chainstate.CoinsDB().HaveCoin(created), marked_as_written);
}

BOOST_AUTO_TEST_SUITE_END()
