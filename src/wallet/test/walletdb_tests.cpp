// Copyright (c) 2012-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <test/util/setup_common.h>
#include <clientversion.h>
#include <streams.h>
#include <uint256.h>
#include <wallet/test/util.h>
#include <wallet/wallet.h>
#include <wallet/walletdb.h>

#include <boost/test/unit_test.hpp>

#include <string>
#include <vector>

namespace wallet {
BOOST_FIXTURE_TEST_SUITE(walletdb_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(walletdb_readkeyvalue)
{
    /**
     * When ReadKeyValue() reads from either a "key" or "wkey" it first reads the DataStream into a
     * CPrivKey or CWalletKey respectively and then reads a hash of the pubkey and privkey into a uint256.
     * Wallets from 0.8 or before do not store the pubkey/privkey hash, trying to read the hash from old
     * wallets throws an exception, for backwards compatibility this read is wrapped in a try block to
     * silently fail. The test here makes sure the type of exception thrown from DataStream::read()
     * matches the type we expect, otherwise we need to update the "key"/"wkey" exception type caught.
     */
    DataStream ssValue{};
    uint256 dummy;
    BOOST_CHECK_THROW(ssValue >> dummy, std::ios_base::failure);
}

// Bells: what the listeners of a transaction of the wallet file hear
BOOST_AUTO_TEST_CASE(walletdb_txn_listeners)
{
    FaultInjectingDatabase database;
    std::vector<std::string> heard;
    const auto listener{[&](const std::string& name) {
        return DbTxnListener{.on_commit = [&heard, name] { heard.push_back("commit " + name); }, .on_abort = [&heard, name] { heard.push_back("abort " + name); }};
    }};
    const auto has_name{[&] { return database.HasRecordType(DBKeys::NAME); }};
    using Heard = std::vector<std::string>;

    // Committed: in the order of registration, once
    {
        WalletBatch batch(database);
        BOOST_REQUIRE(batch.TxnBegin());
        batch.RegisterTxnListener(listener("a"));
        batch.RegisterTxnListener({.on_commit = {}, .on_abort = {}});
        batch.RegisterTxnListener(listener("b"));
        BOOST_REQUIRE(batch.TxnCommit());
        BOOST_CHECK(heard == (Heard{"commit a", "commit b"}));
    }
    BOOST_CHECK(heard == (Heard{"commit a", "commit b"}));
    heard.clear();

    // Aborted: the last one first, and one that is empty is passed over
    {
        WalletBatch batch(database);
        BOOST_REQUIRE(batch.TxnBegin());
        batch.RegisterTxnListener(listener("a"));
        batch.RegisterTxnListener({.on_commit = {}, .on_abort = {}});
        batch.RegisterTxnListener(listener("b"));
        BOOST_REQUIRE(batch.WriteName("address", "name"));
        BOOST_REQUIRE(batch.TxnAbort());
        BOOST_CHECK(heard == (Heard{"abort b", "abort a"}));
    }
    BOOST_CHECK(heard == (Heard{"abort b", "abort a"}));
    BOOST_CHECK(!has_name());
    heard.clear();

    // A batch that goes away with its transaction open, as when an exception passes: aborted
    {
        WalletBatch batch(database);
        BOOST_REQUIRE(batch.TxnBegin());
        batch.RegisterTxnListener(listener("a"));
        batch.RegisterTxnListener(listener("b"));
        BOOST_REQUIRE(batch.WriteName("address", "name"));
        BOOST_CHECK(heard.empty());
    }
    BOOST_CHECK(heard == (Heard{"abort b", "abort a"}));
    BOOST_CHECK(!has_name());
    heard.clear();

    // A commit that fails: nothing is heard until the transaction is given up
    {
        WalletBatch batch(database);
        BOOST_REQUIRE(batch.TxnBegin());
        batch.RegisterTxnListener(listener("a"));
        BOOST_REQUIRE(batch.WriteName("address", "name"));
        database.FailNextCommit();
        BOOST_CHECK(!batch.TxnCommit());
        BOOST_CHECK(heard.empty());
    }
    BOOST_CHECK(heard == (Heard{"abort a"}));
    BOOST_CHECK(!has_name());
    heard.clear();

    // An abort that fails: the listeners hear nothing from it. They hear of the end of the
    // transaction when the batch goes away, and the database drops the changes then.
    {
        WalletBatch batch(database);
        BOOST_REQUIRE(batch.TxnBegin());
        batch.RegisterTxnListener(listener("a"));
        batch.RegisterTxnListener(listener("b"));
        BOOST_REQUIRE(batch.WriteName("address", "name"));
        database.FailNextAbort();
        BOOST_CHECK(!batch.TxnAbort());
        BOOST_CHECK(heard.empty());
        database.FailNextAbort();
    }
    BOOST_CHECK(!database.HasPendingFailure());
    BOOST_CHECK(heard == (Heard{"abort b", "abort a"}));
    BOOST_CHECK(!has_name());
    heard.clear();

    // The database is free for the next transaction, and that one is written
    {
        WalletBatch batch(database);
        BOOST_REQUIRE(batch.TxnBegin());
        batch.RegisterTxnListener(listener("a"));
        BOOST_REQUIRE(batch.WriteName("address", "name"));
        BOOST_REQUIRE(batch.TxnCommit());
    }
    BOOST_CHECK(heard == (Heard{"commit a"}));
    BOOST_CHECK(has_name());
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace wallet
