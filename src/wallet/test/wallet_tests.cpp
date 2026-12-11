// Copyright (c) 2012-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/wallet.h>

#include <algorithm>
#include <array>
#include <utility>
#include <string>
#include <optional>
#include <iterator>
#include <functional>
#include <cstdint>
#include <future>
#include <map>
#include <memory>
#include <set>
#include <stdexcept>
#include <vector>

#include <addresstype.h>
#include <interfaces/chain.h>
#include <key_io.h>
#include <node/blockstorage.h>
#include <node/types.h>
#include <policy/policy.h>
#include <pq/pqhd_kdf.h>
#include <pq/pq_scheme.h>
#include <rpc/request.h>
#include <rpc/server.h>
#include <rpc/util.h>
#include <scheduler.h>
#include <script/solver.h>
#include <test/util/common.h>
#include <test/util/logging.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <test/util/time.h>
#include <util/check.h>
#include <util/strencodings.h>
#include <util/translation.h>
#include <validation.h>
#include <validationinterface.h>
#include <wallet/coincontrol.h>
#include <wallet/context.h>
#include <wallet/quantum.h>
#include <wallet/receive.h>
#include <wallet/spend.h>
#include <wallet/test/util.h>
#include <wallet/test/wallet_test_fixture.h>

#include <boost/test/unit_test.hpp>
#include <univalue.h>

using node::MAX_BLOCKFILE_SIZE;

namespace wallet {
RPCMethod walletpassphrase();

// Ensure that fee levels defined in the wallet are at least as high
// as the default levels for node policy.
static_assert(DEFAULT_TRANSACTION_MINFEE >= DEFAULT_MIN_RELAY_TX_FEE, "wallet minimum fee is smaller than default relay fee");
static_assert(WALLET_INCREMENTAL_RELAY_FEE >= DEFAULT_INCREMENTAL_RELAY_FEE, "wallet incremental fee is smaller than default incremental relay fee");

BOOST_FIXTURE_TEST_SUITE(wallet_tests, WalletTestingSetup)

static CMutableTransaction TestSimpleSpend(const CTransaction& from, uint32_t index, const CKey& key, const CScript& pubkey)
{
    CMutableTransaction mtx;
    mtx.vout.emplace_back(from.vout[index].nValue - DEFAULT_TRANSACTION_MAXFEE, pubkey);
    mtx.vin.push_back({CTxIn{from.GetHash(), index}});
    FillableSigningProvider keystore;
    keystore.AddKey(key);
    std::map<COutPoint, Coin> coins;
    coins[mtx.vin[0].prevout].out = from.vout[index];
    std::map<int, bilingual_str> input_errors;
    BOOST_CHECK(SignTransaction(mtx, &keystore, coins, {.sighash_type = SIGHASH_ALL}, input_errors));
    return mtx;
}

static void AddKey(CWallet& wallet, const CKey& key)
{
    LOCK(wallet.cs_wallet);
    FlatSigningProvider provider;
    std::string error;
    auto descs = Parse("combo(" + EncodeSecret(key) + ")", provider, error, /* require_checksum=*/ false);
    assert(descs.size() == 1);
    auto& desc = descs.at(0);
    WalletDescriptor w_desc(std::move(desc), 0, 0, 1, 1);
    Assert(wallet.AddWalletDescriptor(w_desc, provider, "", false));
}

namespace {
struct EncryptionFailureSetup : TestingSetup {
    WalletContext context;
    FaultInjectingDatabase* fail_db{nullptr};
    std::shared_ptr<CWallet> wallet;
    FakeNodeClock clock; // Frozen time makes EncryptMasterKey use the default KDF iteration count

    explicit EncryptionFailureSetup(ChainType chain = ChainType::MAIN) : TestingSetup{chain}
    {
        context.args = &m_args;
        m_args.ForceSetArg("-keypool", "1"); // Failure injection does not depend on keypool depth
        context.chain = m_node.chain.get();
        RecreateWallet(WALLET_FLAG_DESCRIPTORS);
    }

    void RecreateWallet(uint64_t create_flags)
    {
        if (wallet) TestUnloadWallet(std::move(wallet));
        auto database{std::make_unique<FaultInjectingDatabase>()};
        fail_db = database.get();
        wallet = TestCreateWallet(std::move(database), context, create_flags);
    }

    //! Bells: a wallet without PQ keys, as 3.x made it
    void RecreateWalletWithoutQuantumKeys()
    {
        if (wallet) TestUnloadWallet(std::move(wallet));
        auto database{std::make_unique<FaultInjectingDatabase>()};
        fail_db = database.get();
        wallet = TestCreateWalletWithoutQuantumKeys(std::move(database), context);
    }

    ~EncryptionFailureSetup() { TestUnloadWallet(std::move(wallet)); }
};

//! Bells: the same on regtest, where the wallet gives PQ addresses
struct QuantumEncryptionFailureSetup : EncryptionFailureSetup {
    QuantumEncryptionFailureSetup() : EncryptionFailureSetup{ChainType::REGTEST} {}
};
} // namespace

//! Bells: no address is given when the wallet file cannot record that it is used
BOOST_FIXTURE_TEST_CASE(new_address_write_failure, QuantumEncryptionFailureSetup)
{
    for (const OutputType type : {OutputType::BECH32, OutputType::QUANTUM}) {
        const auto first{wallet->GetNewDestination(type, "")};
        BOOST_REQUIRE(first);
        // The index is written with the descriptor. The first write is that of the pool refill,
        // which comes before the address is taken.
        fail_db->FailNextWrite(DBKeys::WALLETDESCRIPTOR, /*match_skip_count=*/1);
        const auto failed{wallet->GetNewDestination(type, "")};
        BOOST_CHECK(!fail_db->HasPendingFailure());
        BOOST_CHECK(!failed);
        BOOST_CHECK_EQUAL(util::ErrorString(failed).original, "Error: The address could not be recorded in the wallet file");
        // The address that was not given is the next one
        const auto second{wallet->GetNewDestination(type, "")};
        BOOST_REQUIRE(second);
        BOOST_CHECK(*first != *second);
        LOCK(wallet->cs_wallet);
        auto* spkm{dynamic_cast<DescriptorScriptPubKeyMan*>(wallet->GetScriptPubKeyMan(type, /*internal=*/false))};
        BOOST_REQUIRE(spkm);
        LOCK(spkm->cs_desc_man);
        BOOST_CHECK_EQUAL(spkm->GetWalletDescriptor().GetNext(), 2);
    }
}

namespace {
//! What the descriptor of an address type has, and what the wallet knows of it
struct DescriptorState {
    int32_t start{0}, next{0}, end{0};
    std::set<CScript> scripts;
    std::map<uint32_t, std::map<uint32_t, std::vector<unsigned char>>> quantum_keys;
    size_t known_to_wallet{0}; //!< how many of the scripts the wallet takes as its own
    bool operator==(const DescriptorState&) const = default;
};

DescriptorScriptPubKeyMan& ReceiveDescriptor(CWallet& w, OutputType type) EXCLUSIVE_LOCKS_REQUIRED(w.cs_wallet)
{
    return *Assert(dynamic_cast<DescriptorScriptPubKeyMan*>(w.GetScriptPubKeyMan(type, /*internal=*/false)));
}

DescriptorState StateOf(CWallet& w, OutputType type)
{
    LOCK(w.cs_wallet);
    DescriptorScriptPubKeyMan& spkm{ReceiveDescriptor(w, type)};
    DescriptorState state;
    const auto scripts{spkm.GetScriptPubKeys()};
    state.scripts = {scripts.begin(), scripts.end()};
    for (const CScript& script : state.scripts) state.known_to_wallet += w.IsMine(script);
    LOCK(spkm.cs_desc_man);
    const WalletDescriptor& descriptor{spkm.GetWalletDescriptor()};
    state.start = descriptor.GetStart();
    state.next = descriptor.GetNext();
    state.end = descriptor.GetEnd();
    for (const auto& [key_exp, keys] : descriptor.cache.GetCachedDerivedQuantumPubKeys()) {
        state.quantum_keys[key_exp] = {keys.begin(), keys.end()};
    }
    return state;
}

//! The same of a wallet that is read from a copy of the file as it is now
DescriptorState StateInFile(WalletDatabase& database, WalletContext& context, OutputType type)
{
    auto reloaded{TestLoadWallet(DuplicateMockDatabase(database), context)};
    const DescriptorState state{StateOf(*reloaded, type)};
    TestUnloadWallet(std::move(reloaded));
    return state;
}

//! The public keys of P2WPKH scripts of the descriptor, each with a check that it signs for it
std::vector<CPubKey> SignablePubKeys(CWallet& w, OutputType type, const std::set<CScript>& scripts)
{
    LOCK(w.cs_wallet);
    std::vector<CPubKey> pubkeys;
    for (const CScript& script : scripts) {
        CTxDestination dest;
        BOOST_REQUIRE(ExtractDestination(script, dest));
        const auto* keyhash{std::get_if<WitnessV0KeyHash>(&dest)};
        BOOST_REQUIRE(keyhash);
        CPubKey pubkey;
        BOOST_REQUIRE(Assert(ReceiveDescriptor(w, type).GetSolvingProvider(script))->GetPubKey(ToKeyID(*keyhash), pubkey));
        BOOST_REQUIRE(ReceiveDescriptor(w, type).GetSigningProvider(pubkey));
        pubkeys.push_back(pubkey);
    }
    return pubkeys;
}

size_t CountRecords(WalletDatabase& database)
{
    size_t count{0};
    const auto batch{database.MakeBatch()};
    const auto cursor{batch->GetNewCursor()};
    DataStream key, value;
    while (cursor->Next(key, value) == DatabaseCursor::Status::MORE) ++count;
    return count;
}
} // namespace

//! Bells: a refill of the pool is written whole or it changes nothing, in the descriptor, in what
//! the wallet knows of it and in the wallet file
BOOST_FIXTURE_TEST_CASE(refill_failure_changes_nothing, QuantumEncryptionFailureSetup)
{
    for (const OutputType type : {OutputType::BECH32, OutputType::QUANTUM, OutputType::QUANTUM_HYBRID}) {
        const DescriptorState before{StateOf(*wallet, type)};
        BOOST_REQUIRE(StateInFile(*fail_db, context, type) == before);
        BOOST_CHECK_EQUAL(before.known_to_wallet, before.scripts.size());
        const auto refill{[&](CWallet& w) { return WITH_LOCK(w.cs_wallet, return ReceiveDescriptor(w, type).TopUp(5)); }};

        // What the refill makes, taken from a wallet of a copy of the file
        std::set<CScript> to_come;
        std::vector<CPubKey> pubkeys_to_come;
        {
            auto twin{TestLoadWallet(DuplicateMockDatabase(*fail_db), context)};
            BOOST_REQUIRE(refill(*twin));
            const DescriptorState made{StateOf(*twin, type)};
            std::set_difference(made.scripts.begin(), made.scripts.end(), before.scripts.begin(), before.scripts.end(), std::inserter(to_come, to_come.end()));
            BOOST_REQUIRE_EQUAL(to_come.size(), 4U); // the pool of the fixture has one item
            if (type == OutputType::BECH32) pubkeys_to_come = SignablePubKeys(*twin, type, to_come);
            TestUnloadWallet(std::move(twin));
        }

        // A write that fails, and a commit that fails. The first, the third and the last of the
        // four keys: the items before the one that fails were in memory already.
        std::vector<std::pair<std::function<void()>, std::string>> failures{
            {[&] { fail_db->FailNextWrite(DBKeys::WALLETDESCRIPTOR); }, "TopUpWithDB: writing descriptor failed"},
            {[&] { fail_db->FailNextCommit(); }, "Error during descriptors keypool top up. Cannot commit changes"},
        };
        if (IsQuantumOutputType(type)) {
            for (const size_t skip : {0, 2, 3}) {
                failures.emplace_back([&, skip] { fail_db->FailNextWrite(DBKeys::WALLETDESCRIPTORQCACHE, skip); }, "TopUpWithDB: writing cache items failed");
            }
        }
        for (const auto& [fail, reason] : failures) {
            fail();
            BOOST_CHECK_EXCEPTION(refill(*wallet), std::runtime_error, HasReason{reason});
            BOOST_CHECK(!fail_db->HasPendingFailure());
            BOOST_CHECK(StateOf(*wallet, type) == before);
            BOOST_CHECK(StateInFile(*fail_db, context, type) == before);
            // The wallet did not hear of scripts that its file does not have
            LOCK(wallet->cs_wallet);
            for (const CScript& script : to_come) BOOST_CHECK(!wallet->IsMine(script));
            // and the descriptor does not sign for public keys of items that it does not have
            for (const CPubKey& pubkey : pubkeys_to_come) BOOST_CHECK(!ReceiveDescriptor(*wallet, type).GetSigningProvider(pubkey));
        }

        // The pool that is there still gives its address, and the next refill is complete
        BOOST_CHECK(wallet->GetNewDestination(type, ""));
        BOOST_REQUIRE(refill(*wallet));
        const DescriptorState after{StateOf(*wallet, type)};
        BOOST_CHECK_EQUAL(after.next, before.next + 1);
        BOOST_CHECK_EQUAL(after.end, after.next + 5);
        BOOST_CHECK_EQUAL(after.scripts.size(), before.scripts.size() + 5);
        BOOST_CHECK(std::includes(after.scripts.begin(), after.scripts.end(), to_come.begin(), to_come.end()));
        BOOST_CHECK_EQUAL(after.known_to_wallet, after.scripts.size());
        BOOST_CHECK(StateInFile(*fail_db, context, type) == after);
        LOCK(wallet->cs_wallet);
        for (const CPubKey& pubkey : pubkeys_to_come) BOOST_CHECK(ReceiveDescriptor(*wallet, type).GetSigningProvider(pubkey));
    }
}

namespace {
//! A descriptor object whose refill can be called as code of the wallet calls it
struct OpenDescriptorManager : DescriptorScriptPubKeyMan {
    OpenDescriptorManager(WalletStorage& storage, WalletDescriptor& descriptor, int64_t keypool_size) : DescriptorScriptPubKeyMan(storage, descriptor, keypool_size) {}
    using DescriptorScriptPubKeyMan::TopUpWithDB;
};
} // namespace

//! Bells: a refill that is called with a batch that has no transaction is written whole all the same
BOOST_FIXTURE_TEST_CASE(refill_without_a_transaction, QuantumEncryptionFailureSetup)
{
    CExtKey extkey;
    extkey.SetSeed(std::array<std::byte, 32>{});
    FlatSigningProvider none;
    std::string error;
    auto parsed{Parse("wpkh(" + EncodeExtPubKey(extkey.Neuter()) + "/0/*)", none, error, /*require_checksum=*/false)};
    BOOST_REQUIRE_MESSAGE(parsed.size() == 1, error);
    const std::shared_ptr<Descriptor> desc{std::move(parsed.at(0))};

    auto database{std::make_unique<FaultInjectingDatabase>()};
    FaultInjectingDatabase& db{*database};
    CWallet keystore(m_node.chain.get(), "", std::move(database));
    keystore.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    const size_t records{CountRecords(db)};
    WalletDescriptor w_desc(desc, /*creation_time=*/1, /*range_start=*/0, /*range_end=*/0, /*next_index=*/0);
    OpenDescriptorManager spkm(keystore, w_desc, /*keypool_size=*/3);
    LOCK(keystore.cs_wallet);
    const auto end{[&] { return WITH_LOCK(spkm.cs_desc_man, return spkm.GetWalletDescriptor().GetEnd()); }};

    for (const auto& [fail, reason] : std::vector<std::pair<std::function<void()>, std::string>>{
             {[&] { db.FailNextWrite(DBKeys::WALLETDESCRIPTOR); }, "TopUpWithDB: writing descriptor failed"},
             {[&] { db.FailNextCommit(); }, "TopUpWithDB: the refill could not be committed to the wallet file"},
         }) {
        fail();
        WalletBatch batch(keystore.GetDatabase());
        BOOST_CHECK_EXCEPTION(spkm.TopUpWithDB(batch), std::runtime_error, HasReason{reason});
        BOOST_CHECK(!db.HasPendingFailure());
        BOOST_CHECK(!batch.HasActiveTxn());
        BOOST_CHECK(spkm.GetScriptPubKeys().empty());
        BOOST_CHECK_EQUAL(end(), 0);
        BOOST_CHECK_EQUAL(CountRecords(db), records);
    }
    {
        WalletBatch batch(keystore.GetDatabase());
        BOOST_CHECK(spkm.TopUpWithDB(batch));
        BOOST_CHECK(!batch.HasActiveTxn());
    }
    const auto scripts{spkm.GetScriptPubKeys()};
    BOOST_CHECK_EQUAL(scripts.size(), 3U);
    BOOST_CHECK_EQUAL(end(), 3);
    BOOST_CHECK(db.HasRecordType(DBKeys::WALLETDESCRIPTOR));
    // The wallet was told of the scripts. The object is not one of the wallet, so it forgets them here.
    for (const CScript& script : scripts) BOOST_CHECK(keystore.IsMine(script));
    keystore.TopUpAbortCallback({scripts.begin(), scripts.end()}, &spkm);
    for (const CScript& script : scripts) BOOST_CHECK(!keystore.IsMine(script));
}

//! Bells: an address that is given back counts as given back only when the wallet file says so
BOOST_FIXTURE_TEST_CASE(return_address_write_failure, QuantumEncryptionFailureSetup)
{
    for (const OutputType type : {OutputType::BECH32, OutputType::QUANTUM}) {
        int64_t index{-1};
        CTxDestination first;
        {
            LOCK(wallet->cs_wallet);
            DescriptorScriptPubKeyMan& spkm{ReceiveDescriptor(*wallet, type)};
            BOOST_REQUIRE(spkm.TopUp(4));
            const auto reserved{spkm.GetReservedDestination(type, /*internal=*/false, index)};
            BOOST_REQUIRE(reserved);
            first = *reserved;
            fail_db->FailNextWrite(DBKeys::WALLETDESCRIPTOR);
            spkm.ReturnDestination(index, /*internal=*/false, first);
            BOOST_CHECK(!fail_db->HasPendingFailure());
        }
        // Not written: it stays reserved, here and in the file
        BOOST_CHECK_EQUAL(StateOf(*wallet, type).next, index + 1);
        BOOST_CHECK_EQUAL(StateInFile(*fail_db, context, type).next, index + 1);
        {
            LOCK(wallet->cs_wallet);
            DescriptorScriptPubKeyMan& spkm{ReceiveDescriptor(*wallet, type)};
            int64_t second_index{-1};
            const auto second{spkm.GetReservedDestination(type, /*internal=*/false, second_index)};
            BOOST_REQUIRE(second);
            BOOST_CHECK(*second != first);
            BOOST_CHECK_EQUAL(second_index, index + 1);
            // Written: the same address is the next one again
            spkm.ReturnDestination(second_index, /*internal=*/false, *second);
            const auto again{spkm.GetReservedDestination(type, /*internal=*/false, second_index)};
            BOOST_REQUIRE(again);
            BOOST_CHECK(*again == *second);
            spkm.ReturnDestination(second_index, /*internal=*/false, *again);
        }
        BOOST_CHECK_EQUAL(StateOf(*wallet, type).next, index + 1);
        BOOST_CHECK_EQUAL(StateInFile(*fail_db, context, type).next, index + 1);
        // An address that is not the last one given is not given back, written or not
        {
            LOCK(wallet->cs_wallet);
            DescriptorScriptPubKeyMan& spkm{ReceiveDescriptor(*wallet, type)};
            int64_t earlier{-1}, later{-1};
            const auto one{spkm.GetReservedDestination(type, /*internal=*/false, earlier)};
            const auto two{spkm.GetReservedDestination(type, /*internal=*/false, later)};
            BOOST_REQUIRE(one && two);
            BOOST_REQUIRE_EQUAL(later, earlier + 1);
            fail_db->FailNextWrite(DBKeys::WALLETDESCRIPTOR);
            spkm.ReturnDestination(earlier, /*internal=*/false, *one);
            BOOST_CHECK(!fail_db->HasPendingFailure());
            spkm.ReturnDestination(earlier, /*internal=*/false, *one);
        }
        BOOST_CHECK_EQUAL(StateOf(*wallet, type).next, index + 3);
        BOOST_CHECK_EQUAL(StateInFile(*fail_db, context, type).next, index + 3);
    }
}

//! Bells: a descriptor of the wallet that is given again with a longer range is updated whole or
//! stays what it was, in memory and in the wallet file
BOOST_FIXTURE_TEST_CASE(update_descriptor_failure_changes_nothing, QuantumEncryptionFailureSetup)
{
    for (const OutputType type : {OutputType::BECH32, OutputType::QUANTUM}) {
        const DescriptorState before{StateOf(*wallet, type)};
        std::string with_secrets;
        BOOST_REQUIRE(WITH_LOCK(wallet->cs_wallet, return ReceiveDescriptor(*wallet, type).GetDescriptorString(with_secrets, /*priv=*/true)));
        FlatSigningProvider secrets;
        std::string error;
        auto parsed{Parse(with_secrets, secrets, error, /*require_checksum=*/true)};
        BOOST_REQUIRE_MESSAGE(parsed.size() == 1, error);
        const std::shared_ptr<Descriptor> desc{std::move(parsed.at(0))};
        // The scripts that the longer range adds, taken from a wallet of a copy of the file
        std::set<CScript> to_come;
        {
            auto twin{TestLoadWallet(DuplicateMockDatabase(*fail_db), context)};
            BOOST_REQUIRE(WITH_LOCK(twin->cs_wallet, return ReceiveDescriptor(*twin, type).TopUp(before.end - before.next + 3)));
            const DescriptorState made{StateOf(*twin, type)};
            TestUnloadWallet(std::move(twin));
            std::set_difference(made.scripts.begin(), made.scripts.end(), before.scripts.begin(), before.scripts.end(), std::inserter(to_come, to_come.end()));
            BOOST_REQUIRE_EQUAL(to_come.size(), 3U);
        }
        const std::vector<CPubKey> pubkeys_before{type == OutputType::BECH32 ? SignablePubKeys(*wallet, type, before.scripts) : std::vector<CPubKey>{}};
        const auto update{[&] {
            LOCK(wallet->cs_wallet);
            // Three items more, and no cache: every item is made again from the keys
            WalletDescriptor w_desc(desc, /*creation_time=*/1, before.start, before.end + 3, before.next);
            return wallet->AddWalletDescriptor(w_desc, secrets, "", /*internal=*/false);
        }};

        std::vector<std::pair<std::function<void()>, std::string>> failures{
            {[&] { fail_db->FailNextWrite(DBKeys::WALLETDESCRIPTOR); }, "TopUpWithDB: writing descriptor failed"},
            {[&] { fail_db->FailNextCommit(); }, "UpdateWalletDescriptor: the update could not be committed to the wallet file"},
        };
        if (IsQuantumOutputType(type)) {
            for (const size_t skip : {0, 2}) {
                failures.emplace_back([&, skip] { fail_db->FailNextWrite(DBKeys::WALLETDESCRIPTORQCACHE, skip); }, "TopUpWithDB: writing cache items failed");
            }
        }
        for (const auto& [fail, reason] : failures) {
            fail();
            BOOST_CHECK_EXCEPTION((void)update(), std::runtime_error, HasReason{reason});
            BOOST_CHECK(!fail_db->HasPendingFailure());
            BOOST_CHECK(StateOf(*wallet, type) == before);
            BOOST_CHECK(StateInFile(*fail_db, context, type) == before);
            // and it works as before
            BOOST_CHECK(WITH_LOCK(wallet->cs_wallet, return ReceiveDescriptor(*wallet, type).CanGetAddresses()));
            LOCK(wallet->cs_wallet);
            for (const CScript& script : to_come) BOOST_CHECK(!wallet->IsMine(script));
            for (const CScript& script : before.scripts) BOOST_CHECK(wallet->IsMine(script));
            for (const CPubKey& pubkey : pubkeys_before) BOOST_CHECK(ReceiveDescriptor(*wallet, type).GetSigningProvider(pubkey));
        }

        BOOST_REQUIRE(update());
        const DescriptorState after{StateOf(*wallet, type)};
        BOOST_CHECK_EQUAL(after.next, before.next);
        BOOST_CHECK_EQUAL(after.end, before.end + 3);
        BOOST_CHECK_EQUAL(after.scripts.size(), before.scripts.size() + 3);
        BOOST_CHECK(std::includes(after.scripts.begin(), after.scripts.end(), before.scripts.begin(), before.scripts.end()));
        BOOST_CHECK(std::includes(after.scripts.begin(), after.scripts.end(), to_come.begin(), to_come.end()));
        BOOST_CHECK_EQUAL(after.known_to_wallet, after.scripts.size());
        BOOST_CHECK(StateInFile(*fail_db, context, type) == after);
    }
}

//! Bells: a descriptor that the wallet watches is given again with its private key or its seed.
//! When a later write of the update fails, the key or the seed is not kept in memory either.
BOOST_FIXTURE_TEST_CASE(update_descriptor_failure_forgets_new_keys, QuantumEncryptionFailureSetup)
{
    const std::vector<std::pair<std::function<void(FaultInjectingDatabase&)>, std::string>> failures{
        {[](FaultInjectingDatabase& db) { db.FailNextWrite(DBKeys::WALLETDESCRIPTOR); }, "TopUpWithDB: writing descriptor failed"},
        {[](FaultInjectingDatabase& db) { db.FailNextCommit(); }, "UpdateWalletDescriptor: the update could not be committed to the wallet file"},
    };
    // A private key, in a wallet that is not encrypted and in one that is
    for (const bool encrypted : {false, true}) {
        RecreateWallet(WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_BLANK_WALLET);
        const CKey key{GenerateRandomKey()};
        auto* spkm{CreateDescriptor(*wallet, strprintf("combo(%s)", HexStr(key.GetPubKey())), /*success=*/true)};
        WalletDescriptor descriptor{WITH_LOCK(spkm->cs_desc_man, return spkm->GetWalletDescriptor())};
        FlatSigningProvider provider;
        provider.keys.emplace(key.GetPubKey().GetID(), key);
        if (encrypted) {
            BOOST_REQUIRE(wallet->EncryptWallet("passphrase"));
            BOOST_REQUIRE(wallet->Unlock("passphrase"));
        }
        const std::string record_type{encrypted ? DBKeys::WALLETDESCRIPTORCKEY : DBKeys::WALLETDESCRIPTORKEY};
        const auto add_key{[&] { return WITH_LOCK(wallet->cs_wallet, return wallet->AddWalletDescriptor(descriptor, provider, /*label=*/"", /*internal=*/false)); }};
        const auto has_key{[&] { return WITH_LOCK(wallet->cs_wallet, return wallet->GetKey(key.GetPubKey().GetID()).has_value()); }};
        for (const auto& [fail, reason] : failures) {
            fail(*fail_db);
            BOOST_CHECK_EXCEPTION((void)add_key(), std::runtime_error, HasReason{reason});
            BOOST_CHECK(!fail_db->HasPendingFailure());
            BOOST_CHECK(!has_key());
            BOOST_CHECK(!WITH_LOCK(spkm->cs_desc_man, return spkm->HasPrivKey(key.GetPubKey().GetID())));
            BOOST_CHECK(!fail_db->HasRecordType(record_type));
        }
        BOOST_CHECK(add_key());
        BOOST_CHECK(has_key());
        BOOST_CHECK(fail_db->HasRecordType(record_type));
    }

    // A seed of post-quantum keys
    RecreateWallet(WALLET_FLAG_DESCRIPTORS);
    std::string with_seed, without_seed;
    std::optional<WalletDescriptor> source;
    {
        LOCK(wallet->cs_wallet);
        DescriptorScriptPubKeyMan& spkm{ReceiveDescriptor(*wallet, OutputType::QUANTUM)};
        BOOST_REQUIRE(spkm.GetDescriptorString(with_seed, /*priv=*/true));
        BOOST_REQUIRE(spkm.GetDescriptorString(without_seed, /*priv=*/false));
        LOCK(spkm.cs_desc_man);
        source.emplace(spkm.GetWalletDescriptor());
    }
    FlatSigningProvider seeds, none;
    std::string error;
    auto parsed_with{Parse(with_seed, seeds, error, /*require_checksum=*/true)};
    BOOST_REQUIRE_MESSAGE(parsed_with.size() == 1, error);
    auto parsed_without{Parse(without_seed, none, error, /*require_checksum=*/true)};
    BOOST_REQUIRE_MESSAGE(parsed_without.size() == 1, error);
    BOOST_REQUIRE_EQUAL(seeds.quantum_seeds.size(), 1U);
    BOOST_REQUIRE(none.quantum_seeds.empty());
    const std::shared_ptr<Descriptor> desc_with{std::move(parsed_with.at(0))}, desc_without{std::move(parsed_without.at(0))};

    for (const bool encrypted : {false, true}) {
        RecreateWallet(WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_BLANK_WALLET);
        CWallet& keystore{*wallet};
        FaultInjectingDatabase& db{*fail_db};
        const auto add{[&](const std::shared_ptr<Descriptor>& desc, const FlatSigningProvider& provider) {
            LOCK(keystore.cs_wallet);
            WalletDescriptor w_desc(desc, /*creation_time=*/1, source->GetStart(), source->GetEnd(), source->GetNext());
            w_desc.cache = source->cache;
            return keystore.AddWalletDescriptor(w_desc, provider, "", /*internal=*/false);
        }};
        // The descriptor with its keys and without its seed, as a wallet that only watches has it
        const auto watched{add(desc_without, none)};
        BOOST_REQUIRE(watched);
        DescriptorScriptPubKeyMan& spkm{watched->get()};
        if (encrypted) {
            BOOST_REQUIRE(keystore.EncryptWallet("passphrase"));
            BOOST_REQUIRE(keystore.Unlock("passphrase"));
        }
        const std::string record_type{encrypted ? DBKeys::WALLETDESCRIPTORCQSEED : DBKeys::WALLETDESCRIPTORQSEED};
        BOOST_REQUIRE(spkm.GetQuantumSeedIDs().empty());
        BOOST_REQUIRE(!db.HasRecordType(record_type));
        for (const auto& [fail, reason] : failures) {
            fail(db);
            BOOST_CHECK_EXCEPTION((void)add(desc_with, seeds), std::runtime_error, HasReason{reason});
            BOOST_CHECK(!db.HasPendingFailure());
            BOOST_CHECK(spkm.GetQuantumSeedIDs().empty());
            BOOST_CHECK(!db.HasRecordType(record_type));
        }
        BOOST_REQUIRE(add(desc_with, seeds));
        BOOST_CHECK_EQUAL(WITH_LOCK(keystore.cs_wallet, return keystore.GetAllScriptPubKeyMans().size()), 1U);
        BOOST_CHECK_EQUAL(spkm.GetQuantumSeedIDs().size(), 1U);
        BOOST_CHECK(db.HasRecordType(record_type));
        BOOST_CHECK(!db.HasRecordType(encrypted ? DBKeys::WALLETDESCRIPTORQSEED : DBKeys::WALLETDESCRIPTORCQSEED));
    }
}

//! Bells: a descriptor that is new to a wallet is written whole, with its seed and the keys that
//! come in its cache, or the wallet file has nothing of it
BOOST_FIXTURE_TEST_CASE(import_descriptor_failure_writes_nothing, QuantumEncryptionFailureSetup)
{
    std::string with_seed;
    std::optional<WalletDescriptor> source;
    {
        LOCK(wallet->cs_wallet);
        DescriptorScriptPubKeyMan& spkm{ReceiveDescriptor(*wallet, OutputType::QUANTUM)};
        BOOST_REQUIRE(spkm.TopUp(3));
        BOOST_REQUIRE(spkm.GetDescriptorString(with_seed, /*priv=*/true));
        LOCK(spkm.cs_desc_man);
        source.emplace(spkm.GetWalletDescriptor());
    }
    FlatSigningProvider seeds;
    std::string error;
    auto parsed{Parse(with_seed, seeds, error, /*require_checksum=*/true)};
    BOOST_REQUIRE_MESSAGE(parsed.size() == 1, error);
    BOOST_REQUIRE_EQUAL(seeds.quantum_seeds.size(), 1U);
    const std::shared_ptr<Descriptor> desc{std::move(parsed.at(0))};

    auto database{std::make_unique<FaultInjectingDatabase>()};
    FaultInjectingDatabase& db{*database};
    CWallet keystore(m_node.chain.get(), "", std::move(database));
    keystore.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    keystore.m_keypool_size = 1;
    const size_t records{CountRecords(db)};
    const auto import{[&] {
        LOCK(keystore.cs_wallet);
        WalletDescriptor w_desc(desc, /*creation_time=*/1, source->GetStart(), source->GetEnd(), source->GetNext());
        w_desc.cache = source->cache;
        return keystore.AddWalletDescriptor(w_desc, seeds, "", /*internal=*/false);
    }};
    for (const auto& [fail, reason] : std::vector<std::pair<std::function<void()>, std::string>>{
             {[&] { db.FailNextWrite(DBKeys::WALLETDESCRIPTORQCACHE); }, "CreateFromImport: writing cache items failed"},
             {[&] { db.FailNextWrite(DBKeys::WALLETDESCRIPTORQCACHE, 2); }, "CreateFromImport: writing cache items failed"},
             {[&] { db.FailNextWrite(DBKeys::WALLETDESCRIPTORQSEED); }, "UpdateWithSigningProvider: writing descriptor PQ seed failed"},
             {[&] { db.FailNextWrite(DBKeys::WALLETDESCRIPTOR); }, "TopUpWithDB: writing descriptor failed"},
             {[&] { db.FailNextCommit(); }, "CreateFromImport: the descriptor could not be committed to the wallet file"},
         }) {
        fail();
        BOOST_CHECK_EXCEPTION((void)import(), std::runtime_error, HasReason{reason});
        BOOST_CHECK(!db.HasPendingFailure());
        BOOST_CHECK(WITH_LOCK(keystore.cs_wallet, return keystore.GetAllScriptPubKeyMans().empty()));
        BOOST_CHECK_EQUAL(CountRecords(db), records);
        LOCK(keystore.cs_wallet);
        for (const CScript& script : WITH_LOCK(wallet->cs_wallet, return ReceiveDescriptor(*wallet, OutputType::QUANTUM).GetScriptPubKeys())) {
            BOOST_CHECK(!keystore.IsMine(script));
        }
    }
    const auto imported{import()};
    BOOST_REQUIRE(imported);
    const auto given{WITH_LOCK(wallet->cs_wallet, return ReceiveDescriptor(*wallet, OutputType::QUANTUM).GetScriptPubKeys())};
    const auto taken{imported->get().GetScriptPubKeys()};
    BOOST_CHECK((std::set<CScript>{taken.begin(), taken.end()} == std::set<CScript>{given.begin(), given.end()}));
    BOOST_CHECK(db.HasRecordType(DBKeys::WALLETDESCRIPTOR));
    BOOST_CHECK(db.HasRecordType(DBKeys::WALLETDESCRIPTORQSEED));
    BOOST_CHECK(db.HasRecordType(DBKeys::WALLETDESCRIPTORQCACHE));
}

//! Bells: a descriptor that is made in the transaction of its caller. The wallet knows its scripts
//! while the transaction runs, and knows none of them after the transaction is given up, also
//! when the object of the descriptor is gone by then.
BOOST_FIXTURE_TEST_CASE(scripts_of_an_abandoned_transaction_are_forgotten, QuantumEncryptionFailureSetup)
{
    std::string with_seed;
    BOOST_REQUIRE(WITH_LOCK(wallet->cs_wallet, return ReceiveDescriptor(*wallet, OutputType::QUANTUM).GetDescriptorString(with_seed, /*priv=*/true)));
    FlatSigningProvider seeds;
    std::string error;
    auto parsed{Parse(with_seed, seeds, error, /*require_checksum=*/true)};
    BOOST_REQUIRE_MESSAGE(parsed.size() == 1, error);
    const std::shared_ptr<Descriptor> desc{std::move(parsed.at(0))};

    for (const bool object_goes_first : {false, true}) {
        auto database{std::make_unique<FaultInjectingDatabase>()};
        FaultInjectingDatabase& db{*database};
        CWallet keystore(m_node.chain.get(), "", std::move(database));
        keystore.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        const size_t records{CountRecords(db)};
        LOCK(keystore.cs_wallet);
        std::set<CScript> scripts;
        {
            WalletBatch batch(keystore.GetDatabase());
            BOOST_REQUIRE(batch.TxnBegin());
            WalletDescriptor w_desc(desc, /*creation_time=*/1, /*range_start=*/0, /*range_end=*/0, /*next_index=*/0);
            auto spkm{DescriptorScriptPubKeyMan::CreateFromMigration(keystore, batch, w_desc, /*keypool_size=*/3, seeds)};
            const auto made{spkm->GetScriptPubKeys()};
            scripts = {made.begin(), made.end()};
            BOOST_REQUIRE_EQUAL(scripts.size(), 3U);
            for (const CScript& script : scripts) BOOST_CHECK(keystore.IsMine(script));
            if (object_goes_first) spkm.reset();
            // The batch goes away with its transaction open, as when an exception passes
        }
        for (const CScript& script : scripts) BOOST_CHECK(!keystore.IsMine(script));
        BOOST_CHECK_EQUAL(CountRecords(db), records);
    }
}

//! Bells: the signature schemes of the post-quantum address types are set for every side of every
//! type, or nothing changes, in the wallet and in its file
BOOST_FIXTURE_TEST_CASE(set_quantum_schemes_write_failure, QuantumEncryptionFailureSetup)
{
    using Schemes = std::array<std::optional<uint8_t>, 4>;
    const auto schemes_of{[](CWallet& w) {
        LOCK(w.cs_wallet);
        return Schemes{w.GetActiveQuantumScheme(OutputType::QUANTUM, /*internal=*/false), w.GetActiveQuantumScheme(OutputType::QUANTUM, /*internal=*/true),
                       w.GetActiveQuantumScheme(OutputType::QUANTUM_HYBRID, /*internal=*/false), w.GetActiveQuantumScheme(OutputType::QUANTUM_HYBRID, /*internal=*/true)};
    }};
    //! What a wallet has that is read from the file as it is now
    const auto schemes_in_file{[&] {
        auto reloaded{TestLoadWallet(DuplicateMockDatabase(*fail_db), context)};
        const Schemes schemes{schemes_of(*reloaded)};
        TestUnloadWallet(std::move(reloaded));
        return schemes;
    }};
    const uint8_t first{pq::kSchemePrefixMLDSA44};
    const Schemes before{first, first, first, first};
    BOOST_REQUIRE(schemes_of(*wallet) == before);
    BOOST_REQUIRE(schemes_in_file() == before);
    const std::vector<std::pair<OutputType, uint8_t>> wanted{{OutputType::QUANTUM, pq::kSchemePrefixFalcon512}, {OutputType::QUANTUM_HYBRID, pq::kSchemePrefixMLDSA65}};
    const Schemes after{pq::kSchemePrefixFalcon512, pq::kSchemePrefixFalcon512, pq::kSchemePrefixMLDSA65, pq::kSchemePrefixMLDSA65};
    const auto set{[&] { return WITH_LOCK(wallet->cs_wallet, return wallet->SetActiveQuantumSchemes(wanted)); }};
    const auto check_nothing_changed{[&](const util::Result<bool>& result) {
        BOOST_CHECK(!fail_db->HasPendingFailure());
        BOOST_REQUIRE(!result);
        BOOST_CHECK_EQUAL(util::ErrorString(result).original, "Error: The wallet file could not be written. Nothing was changed.");
        BOOST_CHECK(schemes_of(*wallet) == before);
        BOOST_CHECK(schemes_in_file() == before);
    }};

    // Each of the four records in turn cannot be written: receiving and change of the first
    // address type, then of the second
    for (const auto& [record, skip] : {std::pair{DBKeys::ACTIVEEXTERNALSPK, size_t{0}}, std::pair{DBKeys::ACTIVEINTERNALSPK, size_t{0}},
                                       std::pair{DBKeys::ACTIVEEXTERNALSPK, size_t{1}}, std::pair{DBKeys::ACTIVEINTERNALSPK, size_t{1}}}) {
        fail_db->FailNextWrite(record, skip);
        check_nothing_changed(set());
    }
    // The descriptors of the schemes were made at the first attempt and are kept
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK(!wallet->QuantumSchemeNeedsKeys(OutputType::QUANTUM, pq::kSchemePrefixFalcon512));
        BOOST_CHECK(!wallet->QuantumSchemeNeedsKeys(OutputType::QUANTUM_HYBRID, pq::kSchemePrefixMLDSA65));
    }
    // The four are written and cannot be committed
    fail_db->FailNextCommit();
    check_nothing_changed(set());

    // One of several that is refused: none is set, and no keys are made for the others
    {
        LOCK(wallet->cs_wallet);
        const size_t count{wallet->GetAllScriptPubKeyMans().size()};
        const auto refused{wallet->SetActiveQuantumSchemes({{OutputType::QUANTUM, pq::kSchemePrefixMLDSA87}, {OutputType::BECH32, pq::kSchemePrefixMLDSA87}})};
        BOOST_REQUIRE(!refused);
        BOOST_CHECK_EQUAL(util::ErrorString(refused).original, "A signature scheme is chosen for the post-quantum address types only");
        BOOST_CHECK_EQUAL(wallet->GetAllScriptPubKeyMans().size(), count);
        // The same for a scheme that is not known
        const auto unknown{wallet->SetActiveQuantumSchemes({{OutputType::QUANTUM, pq::kSchemePrefixMLDSA87}, {OutputType::QUANTUM_HYBRID, uint8_t{0xff}}})};
        BOOST_REQUIRE(!unknown);
        BOOST_CHECK_EQUAL(util::ErrorString(unknown).original, "The signature scheme is not known");
        BOOST_CHECK_EQUAL(wallet->GetAllScriptPubKeyMans().size(), count);
    }
    BOOST_CHECK(schemes_of(*wallet) == before);

    // Without a failure all four are set, in the wallet and in its file
    const auto done{set()};
    BOOST_REQUIRE(done);
    BOOST_CHECK(*done);
    BOOST_CHECK(schemes_of(*wallet) == after);
    BOOST_CHECK(schemes_in_file() == after);
    const auto again{set()};
    BOOST_REQUIRE(again);
    BOOST_CHECK(!*again);

    // An address type that the wallet has no descriptor in use for: refused, and none is set
    // for the type that it has
    {
        LOCK(wallet->cs_wallet);
        for (const bool internal : {false, true}) {
            wallet->DeactivateScriptPubKeyMan(Assert(wallet->GetScriptPubKeyMan(OutputType::QUANTUM_HYBRID, internal))->GetID(), OutputType::QUANTUM_HYBRID, internal);
        }
        const size_t count{wallet->GetAllScriptPubKeyMans().size()};
        const auto refused{wallet->SetActiveQuantumSchemes({{OutputType::QUANTUM, pq::kSchemePrefixMLDSA87}, {OutputType::QUANTUM_HYBRID, pq::kSchemePrefixMLDSA87}})};
        BOOST_REQUIRE(!refused);
        BOOST_CHECK_EQUAL(util::ErrorString(refused).original, strprintf("Error: No %s addresses available.", FormatOutputType(OutputType::QUANTUM_HYBRID)));
        BOOST_CHECK_EQUAL(wallet->GetAllScriptPubKeyMans().size(), count);
    }
    BOOST_CHECK((schemes_of(*wallet) == Schemes{pq::kSchemePrefixFalcon512, pq::kSchemePrefixFalcon512, std::nullopt, std::nullopt}));
}

BOOST_FIXTURE_TEST_CASE(encrypt_wallet_master_key_write_failure, EncryptionFailureSetup)
{
    AddKey(*wallet, GenerateRandomKey());

    fail_db->FailNextWrite(DBKeys::MASTER_KEY); // The injected failure affects only the first attempt
    for (bool success : {false, true}) {
        BOOST_CHECK_EQUAL(wallet->EncryptWallet("passphrase"), success);
        BOOST_CHECK_EQUAL(wallet->HasEncryptionKeys(), success);
        BOOST_CHECK_EQUAL(wallet->HaveCryptedKeys(), success);
        BOOST_CHECK_EQUAL(fail_db->HasRecordType(DBKeys::MASTER_KEY), success);
        BOOST_CHECK_EQUAL(fail_db->HasRecordType(DBKeys::WALLETDESCRIPTORKEY), !success);
        BOOST_CHECK_EQUAL(fail_db->HasRecordType(DBKeys::WALLETDESCRIPTORCKEY), success);
    }
}

BOOST_FIXTURE_TEST_CASE(encrypt_wallet_commit_failure, EncryptionFailureSetup)
{
    AddKey(*wallet, GenerateRandomKey());

    fail_db->FailNextCommit(); // The injected failure affects only the first attempt
    test_only_CheckFailuresAreExceptionsNotAborts mock_checks; // Keep abort regressions observable
    BOOST_CHECK(!wallet->EncryptWallet("passphrase"));
    BOOST_CHECK(!wallet->HasEncryptionKeys());
    BOOST_CHECK(!wallet->HaveCryptedKeys());
    BOOST_CHECK(!fail_db->HasRecordType(DBKeys::MASTER_KEY));
    BOOST_CHECK( fail_db->HasRecordType(DBKeys::WALLETDESCRIPTORKEY));
    BOOST_CHECK(!fail_db->HasRecordType(DBKeys::WALLETDESCRIPTORCKEY));
    BOOST_CHECK( wallet->EncryptWallet("passphrase"));
    BOOST_CHECK( wallet->HasEncryptionKeys());
    BOOST_CHECK( wallet->HaveCryptedKeys());
    BOOST_CHECK( fail_db->HasRecordType(DBKeys::MASTER_KEY));
    BOOST_CHECK(!fail_db->HasRecordType(DBKeys::WALLETDESCRIPTORKEY));
    BOOST_CHECK( fail_db->HasRecordType(DBKeys::WALLETDESCRIPTORCKEY));
}

BOOST_FIXTURE_TEST_CASE(encrypt_wallet_descriptor_key_write_failure, EncryptionFailureSetup)
{
    AddKey(*wallet, GenerateRandomKey());

    fail_db->FailNextWrite(DBKeys::WALLETDESCRIPTORCKEY, /*match_skip_count=*/1); // Only one write fails
    for (bool success : {false, true}) {
        BOOST_CHECK_EQUAL(wallet->EncryptWallet("passphrase"), success);
        BOOST_CHECK_EQUAL(wallet->HasEncryptionKeys(), success);
        BOOST_CHECK_EQUAL(wallet->HaveCryptedKeys(), success);
        BOOST_CHECK_EQUAL(fail_db->HasRecordType(DBKeys::MASTER_KEY), success);
        BOOST_CHECK_EQUAL(fail_db->HasRecordType(DBKeys::WALLETDESCRIPTORKEY), !success);
        BOOST_CHECK_EQUAL(fail_db->HasRecordType(DBKeys::WALLETDESCRIPTORCKEY), success);
    }
}

BOOST_FIXTURE_TEST_CASE(encrypt_wallet_descriptor_key_erase_failure, EncryptionFailureSetup)
{
    AddKey(*wallet, GenerateRandomKey());

    fail_db->FailNextErase(DBKeys::WALLETDESCRIPTORKEY); // Only one erase fails
    for (bool success : {false, true}) {
        BOOST_CHECK_EQUAL(wallet->EncryptWallet("passphrase"), success);
        BOOST_CHECK_EQUAL(wallet->HasEncryptionKeys(), success);
        BOOST_CHECK_EQUAL(wallet->HaveCryptedKeys(), success);
        BOOST_CHECK_EQUAL(fail_db->HasRecordType(DBKeys::MASTER_KEY), success);
        BOOST_CHECK_EQUAL(fail_db->HasRecordType(DBKeys::WALLETDESCRIPTORKEY), !success);
        BOOST_CHECK_EQUAL(fail_db->HasRecordType(DBKeys::WALLETDESCRIPTORCKEY), success);
    }
}

BOOST_FIXTURE_TEST_CASE(change_passphrase_master_key_write_failure, EncryptionFailureSetup)
{
    AddKey(*wallet, GenerateRandomKey());
    BOOST_REQUIRE(wallet->EncryptWallet("old_pass"));
    BOOST_REQUIRE(wallet->IsLocked());
    const auto master_key_record{fail_db->GetRecordValue(DBKeys::MASTER_KEY)};
    BOOST_REQUIRE(master_key_record);

    fail_db->FailNextWrite(DBKeys::MASTER_KEY); // The injected failure affects only the first attempt
    const auto changed{wallet->ChangeWalletPassphrase("old_pass", "new_pass")};
    BOOST_REQUIRE(!changed);
    BOOST_CHECK_EQUAL(changed.error().code, WalletErrorCode::GenericError);
    BOOST_CHECK_EQUAL(changed.error().message.original, "Error: Writing the new encryption key to the wallet database failed");
    BOOST_CHECK( wallet->IsLocked());
    BOOST_CHECK( fail_db->GetRecordValue(DBKeys::MASTER_KEY) == master_key_record);
    BOOST_CHECK( wallet->Unlock("old_pass"));
    wallet->Lock();
    BOOST_CHECK(!wallet->Unlock("new_pass"));
    BOOST_CHECK( wallet->ChangeWalletPassphrase("old_pass", "new_pass"));
    BOOST_CHECK( wallet->IsLocked());
    BOOST_CHECK( fail_db->GetRecordValue(DBKeys::MASTER_KEY) != master_key_record);
    BOOST_CHECK( wallet->Unlock("new_pass"));
    wallet->Lock();
    const auto unlocked{wallet->Unlock("old_pass")};
    BOOST_REQUIRE(!unlocked);
    BOOST_CHECK_EQUAL(unlocked.error().code, WalletErrorCode::PassphraseIncorrect);
    BOOST_CHECK_EQUAL(unlocked.error().message.original, "Error: The wallet passphrase entered was incorrect.");
}

BOOST_FIXTURE_TEST_CASE(add_encrypted_descriptor_key_without_plaintext_record, EncryptionFailureSetup)
{
    RecreateWallet(WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_BLANK_WALLET);
    BOOST_REQUIRE(wallet->EncryptWallet("passphrase"));
    BOOST_REQUIRE(wallet->Unlock("passphrase"));

    AddKey(*wallet, GenerateRandomKey());
    BOOST_CHECK( wallet->HaveCryptedKeys());
    BOOST_CHECK( fail_db->HasRecordType(DBKeys::WALLETDESCRIPTORCKEY));
    BOOST_CHECK(!fail_db->HasRecordType(DBKeys::WALLETDESCRIPTORKEY));
}

BOOST_FIXTURE_TEST_CASE(add_descriptor_key_database_failure, EncryptionFailureSetup)
{
    enum class Failure { PlaintextWrite, EncryptedWrite, Erase, Commit };
    for (auto failure : {Failure::PlaintextWrite, Failure::EncryptedWrite, Failure::Erase, Failure::Commit}) {
        const bool encrypted{failure != Failure::PlaintextWrite};
        RecreateWallet(WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_BLANK_WALLET);
        CKey key{GenerateRandomKey()};
        // Add a public descriptor first so the private-key update exercises an existing live manager
        auto* spkm{CreateDescriptor(*wallet, strprintf("combo(%s)", HexStr(key.GetPubKey())), /*success=*/true)};
        WalletDescriptor descriptor{WITH_LOCK(spkm->cs_desc_man, return spkm->GetWalletDescriptor())};
        FlatSigningProvider provider;
        provider.keys.emplace(key.GetPubKey().GetID(), key);
        auto add_key{[&] {
            LOCK(wallet->cs_wallet);
            return wallet->AddWalletDescriptor(descriptor, provider, /*label=*/"", /*internal=*/false);
        }};
        auto has_key{[&] {
            LOCK(wallet->cs_wallet);
            return wallet->GetKey(key.GetPubKey().GetID()).has_value();
        }};
        if (encrypted) {
            BOOST_REQUIRE(wallet->EncryptWallet("passphrase"));
            BOOST_REQUIRE(wallet->Unlock("passphrase"));
        }
        BOOST_CHECK(!has_key());

        const std::string record_type{encrypted ? DBKeys::WALLETDESCRIPTORCKEY : DBKeys::WALLETDESCRIPTORKEY};
        if (failure == Failure::Erase) {
            fail_db->FailNextErase(DBKeys::WALLETDESCRIPTORKEY);
        } else if (failure == Failure::Commit) {
            fail_db->FailNextCommit();
        } else {
            fail_db->FailNextWrite(record_type);
        }
        // Bells: the update of a descriptor is one transaction of the wallet file, so the commit
        // that fails is the one of the whole update, not the one of the key record.
        BOOST_CHECK_EXCEPTION((void)add_key(), std::runtime_error, HasReason{failure == Failure::Commit ?
            "UpdateWalletDescriptor: the update could not be committed to the wallet file" :
            "UpdateWithSigningProvider: writing descriptor private key failed"});
        BOOST_CHECK(!has_key());
        BOOST_CHECK(!fail_db->HasRecordType(record_type));
        BOOST_CHECK( add_key());
        BOOST_CHECK( has_key());
        BOOST_CHECK( fail_db->HasRecordType(record_type));
    }
}

namespace {
//! The descriptors that a wallet takes new addresses from
std::map<std::pair<OutputType, bool>, uint256> ActiveDescriptors(const CWallet& wallet)
{
    LOCK(wallet.cs_wallet);
    std::map<std::pair<OutputType, bool>, uint256> active;
    for (const bool internal : {false, true}) {
        for (const OutputType type : OUTPUT_TYPES) {
            if (const auto* spkm{wallet.GetScriptPubKeyMan(type, internal)}) active[{type, internal}] = spkm->GetID();
        }
    }
    return active;
}

std::set<uint256> AllDescriptors(const CWallet& wallet)
{
    LOCK(wallet.cs_wallet);
    std::set<uint256> ids;
    for (const auto* spkm : wallet.GetAllScriptPubKeyMans()) ids.insert(spkm->GetID());
    return ids;
}

size_t CountRecords(WalletDatabase& database, const std::string& record_type)
{
    const auto batch{database.MakeBatch()};
    const auto cursor{batch->GetNewPrefixCursor(DataStream() << record_type)};
    size_t count{0};
    DataStream key, value;
    while (cursor->Next(key, value) == DatabaseCursor::Status::MORE) ++count;
    return count;
}

size_t CountAllRecords(WalletDatabase& database)
{
    const auto batch{database.MakeBatch()};
    const auto cursor{batch->GetNewCursor()};
    size_t count{0};
    DataStream key, value;
    while (cursor->Next(key, value) == DatabaseCursor::Status::MORE) ++count;
    return count;
}
} // namespace

// Bells: a descriptor whose only secret is the seed of its PQ keys.
static const std::string QUANTUM_SEED_HEX{"404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f"};

static DescriptorScriptPubKeyMan& AddQuantumDescriptor(CWallet& wallet)
{
    LOCK(wallet.cs_wallet);
    FlatSigningProvider provider;
    std::string error;
    auto descs = Parse("qsh(pk(pqhdseed(" + QUANTUM_SEED_HEX + ")/10002h/1h/9h/0h/0h/*h))", provider, error, /*require_checksum=*/false);
    assert(descs.size() == 1);
    assert(provider.keys.empty() && provider.quantum_seeds.size() == 1);
    WalletDescriptor w_desc(std::move(descs.at(0)), 0, 0, 1, 0);
    return Assert(wallet.AddWalletDescriptor(w_desc, provider, "", false))->get();
}

static std::string PrivateString(CWallet& wallet, const DescriptorScriptPubKeyMan& spkm, bool expect_private)
{
    // The lock of the wallet comes before the lock of a descriptor, as in the RPCs.
    LOCK(wallet.cs_wallet);
    std::string out;
    BOOST_CHECK_EQUAL(spkm.GetDescriptorString(out, /*priv=*/true), expect_private);
    return out;
}

BOOST_FIXTURE_TEST_CASE(quantum_seed_records, EncryptionFailureSetup)
{
    // A wallet without keys of its own: every secret record is the seed's.
    RecreateWallet(WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_BLANK_WALLET);
    BOOST_CHECK(!fail_db->HasRecordType(DBKeys::WALLETDESCRIPTORKEY));
    DescriptorScriptPubKeyMan& spkm{AddQuantumDescriptor(*wallet)};
    const std::string with_seed{"qsh(pk(pqhdseed(" + QUANTUM_SEED_HEX + ")/10002h/1h/9h/0h/0h/*h))"};

    // The seed and the derived public keys are in the database, the seed in the clear.
    BOOST_CHECK( fail_db->HasRecordType(DBKeys::WALLETDESCRIPTORQSEED));
    BOOST_CHECK(!fail_db->HasRecordType(DBKeys::WALLETDESCRIPTORCQSEED));
    BOOST_CHECK( fail_db->HasRecordType(DBKeys::WALLETDESCRIPTORQCACHE));
    BOOST_CHECK(!fail_db->HasRecordType(DBKeys::WALLETDESCRIPTORKEY));
    BOOST_CHECK(spkm.HavePrivateKeys());
    BOOST_CHECK(!spkm.HaveCryptedKeys());
    BOOST_CHECK(PrivateString(*wallet, spkm, true).starts_with(with_seed + "#"));
    // The same seed again changes nothing.
    AddQuantumDescriptor(*wallet);
    BOOST_CHECK_EQUAL(CountRecords(*fail_db, DBKeys::WALLETDESCRIPTORQSEED), 1U);

    // Encryption fails as a whole if the encrypted seed cannot be written, or the plain one not erased.
    fail_db->FailNextWrite(DBKeys::WALLETDESCRIPTORCQSEED);
    BOOST_CHECK(!wallet->EncryptWallet("passphrase"));
    fail_db->FailNextErase(DBKeys::WALLETDESCRIPTORQSEED);
    BOOST_CHECK(!wallet->EncryptWallet("passphrase"));
    BOOST_CHECK(!wallet->HasEncryptionKeys());
    BOOST_CHECK(!wallet->HaveCryptedKeys());
    BOOST_CHECK(!fail_db->HasRecordType(DBKeys::MASTER_KEY));
    BOOST_CHECK( fail_db->HasRecordType(DBKeys::WALLETDESCRIPTORQSEED));
    BOOST_CHECK(!fail_db->HasRecordType(DBKeys::WALLETDESCRIPTORCQSEED));
    BOOST_CHECK(!spkm.HaveCryptedKeys());
    BOOST_CHECK(PrivateString(*wallet, spkm, true).starts_with(with_seed + "#"));

    // Encrypted: the plain record is gone, and the seed is given out to an unlocked wallet only.
    BOOST_CHECK(wallet->EncryptWallet("passphrase"));
    BOOST_CHECK(wallet->HasEncryptionKeys());
    BOOST_CHECK(wallet->HaveCryptedKeys());
    BOOST_CHECK(!fail_db->HasRecordType(DBKeys::WALLETDESCRIPTORQSEED));
    BOOST_CHECK_EQUAL(CountRecords(*fail_db, DBKeys::WALLETDESCRIPTORCQSEED), 1U);
    BOOST_CHECK(spkm.HavePrivateKeys());
    BOOST_CHECK(spkm.HaveCryptedKeys());
    BOOST_CHECK(wallet->IsLocked());
    BOOST_CHECK(PrivateString(*wallet, spkm, false).find("pqhdseed") == std::string::npos);
    BOOST_CHECK(!wallet->Unlock("another passphrase"));
    BOOST_CHECK(wallet->IsLocked());
    BOOST_CHECK(wallet->Unlock("passphrase"));
    BOOST_CHECK(PrivateString(*wallet, spkm, true).starts_with(with_seed + "#"));

    // The key of the wallet is checked against the seed: a record that decrypts, but not
    // to the seed of its id, does not pass, and neither does another key.
    {
        FlatSigningProvider parsed;
        std::string error;
        BOOST_REQUIRE_EQUAL(Parse(with_seed, parsed, error, /*require_checksum=*/false).size(), 1U);
        const uint256 seed_id{parsed.quantum_seeds.begin()->first};
        const CKeyingMaterial seed{parsed.quantum_seeds.begin()->second};
        CKeyingMaterial master_key;
        BOOST_REQUIRE(wallet->WithEncryptionKey([&](const CKeyingMaterial& key) { master_key = key; return true; }));
        std::vector<unsigned char> crypted, crypted_other;
        BOOST_REQUIRE(EncryptSecret(master_key, seed, seed_id, crypted));
        BOOST_REQUIRE(EncryptSecret(master_key, CKeyingMaterial(32, 0x55), seed_id, crypted_other));
        BOOST_CHECK(spkm.CheckDecryptionKey(master_key));
        spkm.LoadQuantumSeeds({}, {{seed_id, crypted_other}});
        BOOST_CHECK(!spkm.CheckDecryptionKey(master_key));
        BOOST_CHECK(PrivateString(*wallet, spkm, false).find("pqhdseed") == std::string::npos);
        spkm.LoadQuantumSeeds({}, {{seed_id, crypted}});
        BOOST_CHECK(spkm.CheckDecryptionKey(master_key));
        BOOST_CHECK(!spkm.CheckDecryptionKey(CKeyingMaterial(32, 0x66)));
        BOOST_CHECK(PrivateString(*wallet, spkm, true).starts_with(with_seed + "#"));
    }

    // A second descriptor of the seed, added to the unlocked wallet, stores it encrypted at once.
    {
        LOCK(wallet->cs_wallet);
        FlatSigningProvider provider;
        std::string error;
        auto descs = Parse("qsh(pk(pqhdseed(" + QUANTUM_SEED_HEX + ")/10002h/1h/9h/0h/1h/*h))", provider, error, /*require_checksum=*/false);
        BOOST_REQUIRE_EQUAL(descs.size(), 1U);
        WalletDescriptor w_desc(std::move(descs.at(0)), 0, 0, 1, 0);
        BOOST_REQUIRE(wallet->AddWalletDescriptor(w_desc, provider, "", true));
    }
    BOOST_CHECK(!fail_db->HasRecordType(DBKeys::WALLETDESCRIPTORQSEED));
    BOOST_CHECK_EQUAL(CountRecords(*fail_db, DBKeys::WALLETDESCRIPTORCQSEED), 2U);
    BOOST_CHECK(wallet->Lock());
    BOOST_CHECK(PrivateString(*wallet, spkm, false).find("pqhdseed") == std::string::npos);
}

BOOST_FIXTURE_TEST_CASE(quantum_seed_with_wrong_id, EncryptionFailureSetup)
{
    // Bells: a seed is stored under its own id only.
    RecreateWallet(WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_BLANK_WALLET);
    LOCK(wallet->cs_wallet);
    FlatSigningProvider provider;
    std::string error;
    auto descs = Parse("qsh(pk(pqhdseed(" + QUANTUM_SEED_HEX + ")/10002h/1h/9h/0h/0h/*h))", provider, error, /*require_checksum=*/false);
    BOOST_REQUIRE_EQUAL(descs.size(), 1U);
    auto seed{provider.quantum_seeds.extract(provider.quantum_seeds.begin())};
    seed.key() = uint256::ONE;
    provider.quantum_seeds.insert(std::move(seed));
    WalletDescriptor w_desc(std::move(descs.at(0)), 0, 0, 1, 0);
    BOOST_CHECK_THROW((void)wallet->AddWalletDescriptor(w_desc, provider, "", false), std::runtime_error);
    BOOST_CHECK(!fail_db->HasRecordType(DBKeys::WALLETDESCRIPTORQSEED));
}

BOOST_FIXTURE_TEST_CASE(encrypt_wallet_new_keys_failure, EncryptionFailureSetup)
{
    // Encrypting a wallet first saves its keys encrypted, and then makes a new set of keys in a
    // second database transaction. When the second one fails, the wallet is encrypted already.
    // Bells: the new set has the PQ keys in it. A failure there leaves nothing of the set either.
    enum class Failure { DescriptorWrite, ActiveWrite, QuantumSeedWrite, QuantumKeysWrite, QuantumActiveWrite, Commit };
    for (const auto failure : {Failure::DescriptorWrite, Failure::ActiveWrite, Failure::QuantumSeedWrite, Failure::QuantumKeysWrite, Failure::QuantumActiveWrite, Failure::Commit}) {
        RecreateWallet(WALLET_FLAG_DESCRIPTORS);
        const auto active_before{ActiveDescriptors(*wallet)};
        const auto all_before{AllDescriptors(*wallet)};
        std::pair<std::set<uint256>, uint256> quantum_before;
        {
            LOCK(wallet->cs_wallet);
            quantum_before.first = wallet->GetQuantumSeedIDs(/*active_only=*/false);
            quantum_before.second = Assert(wallet->GetScriptPubKeyMan(OutputType::QUANTUM_HYBRID, true))->GetID();
        }
        BOOST_REQUIRE_EQUAL(active_before.size(), 2 * OUTPUT_TYPES.size());
        BOOST_REQUIRE_EQUAL(all_before.size(), active_before.size() + 4); // Bells: the four PQ descriptors
        BOOST_REQUIRE_EQUAL(quantum_before.first.size(), 1U);
        const size_t quantum_cache_records{CountRecords(*fail_db, DBKeys::WALLETDESCRIPTORQCACHE)};
        const size_t descriptor_records{CountRecords(*fail_db, DBKeys::WALLETDESCRIPTOR)};
        BOOST_REQUIRE_EQUAL(descriptor_records, all_before.size());
        const CTxDestination address_before{*Assert(wallet->GetNewDestination(OutputType::BECH32, ""))};

        // The scripts of the new keys, as far as the wallet got with them
        std::set<CScript> scripts_seen;
        auto connection{wallet->NotifyCanGetAddressesChanged.connect([&] {
            for (const auto* spkm : wallet->GetAllScriptPubKeyMans()) {
                if (all_before.contains(spkm->GetID())) continue;
                for (const auto& script : spkm->GetScriptPubKeys()) scripts_seen.insert(script);
            }
        })};

        switch (failure) {
        case Failure::DescriptorWrite: // The first new descriptor
            fail_db->FailNextWrite(DBKeys::WALLETDESCRIPTOR);
            break;
        case Failure::ActiveWrite: // After three of the new descriptors were taken into use
            fail_db->FailNextWrite(DBKeys::ACTIVEEXTERNALSPK, /*match_skip_count=*/3);
            break;
        case Failure::QuantumSeedWrite: // The new seed of PQ keys. The first four writes of this kind encrypt the seed that the wallet had, once for each descriptor.
            fail_db->FailNextWrite(DBKeys::WALLETDESCRIPTORCQSEED, /*match_skip_count=*/4);
            break;
        case Failure::QuantumKeysWrite: // The public keys of the third new PQ descriptor
            fail_db->FailNextWrite(DBKeys::WALLETDESCRIPTORQCACHE, /*match_skip_count=*/2);
            break;
        case Failure::QuantumActiveWrite: // Taking the last new PQ descriptor into use
            fail_db->FailNextWrite(DBKeys::ACTIVEINTERNALSPK, /*match_skip_count=*/OUTPUT_TYPES.size() + 1);
            break;
        case Failure::Commit: // After all of them were. The first commit is the one of the encryption.
            fail_db->FailNextCommit(/*skip_count=*/1);
            break;
        }
        BOOST_CHECK_EXCEPTION(wallet->EncryptWallet("passphrase"), std::runtime_error,
                              HasReason{"The wallet is encrypted and locked, but new keys could not be created for it"});
        connection.disconnect();
        BOOST_CHECK(!fail_db->HasPendingFailure());
        BOOST_CHECK_EQUAL(scripts_seen.empty(), failure == Failure::DescriptorWrite);

        // Encrypted, and locked like after any other encryption
        BOOST_CHECK(wallet->HasEncryptionKeys());
        BOOST_CHECK(wallet->IsLocked());
        BOOST_CHECK_EQUAL(CountRecords(*fail_db, DBKeys::MASTER_KEY), 1U);
        BOOST_CHECK_EQUAL(CountRecords(*fail_db, DBKeys::WALLETDESCRIPTORKEY), 0U);
        // Bells: the two descriptors of the type quantum have no secp256k1 key
        BOOST_CHECK_EQUAL(CountRecords(*fail_db, DBKeys::WALLETDESCRIPTORCKEY), all_before.size() - 2);

        // Nothing of the new keys is saved, so the wallet does not use them either
        BOOST_CHECK_EQUAL(CountRecords(*fail_db, DBKeys::WALLETDESCRIPTOR), descriptor_records);
        BOOST_CHECK(ActiveDescriptors(*wallet) == active_before);
        BOOST_CHECK(AllDescriptors(*wallet) == all_before);
        BOOST_CHECK_EQUAL(CountRecords(*fail_db, DBKeys::WALLETDESCRIPTORQCACHE), quantum_cache_records);
        BOOST_CHECK_EQUAL(CountRecords(*fail_db, DBKeys::WALLETDESCRIPTORQSEED), 0U);
        BOOST_CHECK_EQUAL(CountRecords(*fail_db, DBKeys::WALLETDESCRIPTORCQSEED), 4U);
        {
            LOCK(wallet->cs_wallet);
            BOOST_CHECK(wallet->GetQuantumSeedIDs(/*active_only=*/false) == quantum_before.first);
            BOOST_CHECK(wallet->GetQuantumSeedIDs(/*active_only=*/true) == quantum_before.first);
            BOOST_CHECK(Assert(wallet->GetScriptPubKeyMan(OutputType::QUANTUM_HYBRID, true))->GetID() == quantum_before.second);
            for (const CScript& script : scripts_seen) {
                BOOST_CHECK(!wallet->IsMine(script));
                BOOST_CHECK(wallet->GetScriptPubKeyMans(script).empty());
            }
            BOOST_CHECK(wallet->IsMine(address_before));
        }

        // It goes on with the keys it had, and cannot be encrypted a second time
        BOOST_CHECK(!wallet->EncryptWallet("passphrase"));
        BOOST_REQUIRE(wallet->Unlock("passphrase"));
        const CTxDestination address_after{*Assert(wallet->GetNewDestination(OutputType::BECH32, ""))};
        BOOST_CHECK(address_after != address_before);
        {
            LOCK(wallet->cs_wallet);
            const auto owners{wallet->GetScriptPubKeyMans(GetScriptForDestination(address_after))};
            BOOST_REQUIRE_EQUAL(owners.size(), 1U);
            BOOST_CHECK((*owners.begin())->GetID() == active_before.at({OutputType::BECH32, false}));
        }
        BOOST_CHECK(wallet->Lock());
    }
}

BOOST_FIXTURE_TEST_CASE(add_missing_quantum_keys_failure, EncryptionFailureSetup)
{
    // Bells: a wallet from before PQ keys gets them in one database transaction, after its file
    // was copied. When the copy or the transaction fails, the wallet is as it was, in memory and
    // in its file, no copy is left behind, and the next attempt works.
    RecreateWalletWithoutQuantumKeys();
    const auto all_before{AllDescriptors(*wallet)};
    const size_t records_before{CountAllRecords(*fail_db)};
    LOCK(wallet->cs_wallet);
    BOOST_REQUIRE(wallet->LacksQuantumKeys());
    const auto active_before{wallet->GetActiveScriptPubKeyMans()};

    enum class Failure { Backup, SeedWrite, KeysWrite, DescriptorWrite, ActiveWrite, LastSeedWrite, LastActiveWrite, Commit };
    for (const auto failure : {Failure::Backup, Failure::SeedWrite, Failure::KeysWrite, Failure::DescriptorWrite, Failure::ActiveWrite, Failure::LastSeedWrite, Failure::LastActiveWrite, Failure::Commit}) {
        std::string expected;
        switch (failure) {
        case Failure::Backup:
            fail_db->FailNextBackup();
            expected = "Post-quantum keys were not added to the wallet \"default wallet\", because a copy of the wallet file could not be made at \"";
            break;
        case Failure::SeedWrite:
            fail_db->FailNextWrite(DBKeys::WALLETDESCRIPTORQSEED);
            expected = "(UpdateWithSigningProvider: writing descriptor PQ seed failed). The wallet is unchanged.";
            break;
        case Failure::KeysWrite:
            fail_db->FailNextWrite(DBKeys::WALLETDESCRIPTORQCACHE);
            expected = "(TopUpWithDB: writing cache items failed). The wallet is unchanged.";
            break;
        case Failure::DescriptorWrite: // The write after the one of the key pool, which is not checked
            fail_db->FailNextWrite(DBKeys::WALLETDESCRIPTOR, /*match_skip_count=*/1);
            expected = "(writing descriptor failed). The wallet is unchanged.";
            break;
        case Failure::ActiveWrite:
            fail_db->FailNextWrite(DBKeys::ACTIVEEXTERNALSPK);
            expected = "writing active ScriptPubKeyMan id failed). The wallet is unchanged.";
            break;
        case Failure::LastSeedWrite: // After three of the four descriptors were made and taken into use
            fail_db->FailNextWrite(DBKeys::WALLETDESCRIPTORQSEED, /*match_skip_count=*/3);
            expected = "(UpdateWithSigningProvider: writing descriptor PQ seed failed). The wallet is unchanged.";
            break;
        case Failure::LastActiveWrite:
            fail_db->FailNextWrite(DBKeys::ACTIVEINTERNALSPK, /*match_skip_count=*/1);
            expected = "writing active ScriptPubKeyMan id failed). The wallet is unchanged.";
            break;
        case Failure::Commit: // After all of them were
            fail_db->FailNextCommit();
            expected = "(the database transaction failed). The wallet is unchanged.";
            break;
        }
        const auto notice{wallet->AddMissingQuantumKeys()};
        BOOST_REQUIRE(notice);
        BOOST_CHECK_MESSAGE(notice->original.find(expected) != std::string::npos, notice->original);
        BOOST_CHECK(notice->original.find("were added") == std::string::npos);
        BOOST_CHECK(!fail_db->HasPendingFailure());
        BOOST_CHECK(AllDescriptors(*wallet) == all_before);
        BOOST_CHECK_EQUAL(CountAllRecords(*fail_db), records_before);
        BOOST_CHECK(wallet->GetActiveScriptPubKeyMans() == active_before);
        BOOST_CHECK(wallet->GetQuantumSeedIDs(/*active_only=*/false).empty());
        BOOST_CHECK(wallet->LacksQuantumKeys());
        BOOST_CHECK(PreQuantumCopies().empty());
    }

    // The next attempt adds them, and leaves the copy.
    const auto notice{wallet->AddMissingQuantumKeys()};
    BOOST_REQUIRE(notice);
    BOOST_CHECK(notice->original.starts_with("Post-quantum keys were added to the wallet"));
    const std::vector<fs::path> copies{PreQuantumCopies()};
    BOOST_REQUIRE_EQUAL(copies.size(), 1U);
    BOOST_CHECK(notice->original.find("\"" + fs::PathToString(copies[0]) + "\"") != std::string::npos);
    BOOST_CHECK_GT(fs::file_size(copies[0]), 0U);
    BOOST_CHECK_EQUAL(AllDescriptors(*wallet).size(), all_before.size() + 4);
    BOOST_CHECK_EQUAL(CountRecords(*fail_db, DBKeys::WALLETDESCRIPTOR), all_before.size() + 4);
    BOOST_CHECK_EQUAL(CountRecords(*fail_db, DBKeys::WALLETDESCRIPTORQSEED), 4U);
    BOOST_CHECK_EQUAL(CountRecords(*fail_db, DBKeys::WALLETDESCRIPTORCQSEED), 0U);
    BOOST_CHECK_EQUAL(wallet->GetActiveScriptPubKeyMans().size(), active_before.size() + 4);
    // A copy that is in the way is not written over: the keys are not added.
    const size_t records_after{CountAllRecords(*fail_db)};
    BOOST_CHECK(!wallet->AddMissingQuantumKeys());
    BOOST_CHECK_EQUAL(CountAllRecords(*fail_db), records_after);
    BOOST_CHECK_EQUAL(PreQuantumCopies().size(), 1U);
}

BOOST_FIXTURE_TEST_CASE(add_missing_quantum_keys_copy_in_the_way, EncryptionFailureSetup)
{
    // Bells: the copy never replaces a file. The clock of this test stands still, so the second
    // wallet of the same name would get the name of the first one's copy.
    RecreateWalletWithoutQuantumKeys();
    BOOST_REQUIRE(WITH_LOCK(wallet->cs_wallet, return wallet->AddMissingQuantumKeys()));
    const std::vector<fs::path> copies{PreQuantumCopies()};
    BOOST_REQUIRE_EQUAL(copies.size(), 1U);
    const auto size{fs::file_size(copies[0])};
    const auto written{fs::last_write_time(copies[0])};
    RecreateWalletWithoutQuantumKeys();
    LOCK(wallet->cs_wallet);
    const size_t records_before{CountAllRecords(*fail_db)};
    const auto notice{wallet->AddMissingQuantumKeys()};
    BOOST_REQUIRE(notice);
    BOOST_CHECK(notice->original.starts_with("Post-quantum keys were not added to the wallet"));
    BOOST_CHECK(wallet->LacksQuantumKeys());
    BOOST_CHECK_EQUAL(CountAllRecords(*fail_db), records_before);
    BOOST_CHECK(PreQuantumCopies() == copies);
    BOOST_CHECK_EQUAL(fs::file_size(copies[0]), size);
    BOOST_CHECK(fs::last_write_time(copies[0]) == written);
}

BOOST_FIXTURE_TEST_CASE(add_missing_quantum_keys_encrypted, EncryptionFailureSetup)
{
    // Bells: in an encrypted wallet the new seed is stored encrypted, and the copy is made at the unlock.
    RecreateWalletWithoutQuantumKeys();
    wallet->m_quantum_keys = false;
    BOOST_REQUIRE(wallet->EncryptWallet("passphrase"));
    wallet->m_quantum_keys = true;
    BOOST_CHECK(PreQuantumCopies().empty());
    BOOST_CHECK_EQUAL(CountRecords(*fail_db, DBKeys::WALLETDESCRIPTORCQSEED), 0U);
    std::vector<bilingual_str> warnings;
    BOOST_REQUIRE(wallet->Unlock("passphrase", &warnings));
    BOOST_CHECK_EQUAL(warnings.size(), 1U);
    BOOST_CHECK_EQUAL(PreQuantumCopies().size(), 1U);
    BOOST_CHECK_EQUAL(CountRecords(*fail_db, DBKeys::WALLETDESCRIPTORCQSEED), 4U);
    BOOST_CHECK_EQUAL(CountRecords(*fail_db, DBKeys::WALLETDESCRIPTORQSEED), 0U);
    // A failure at the unlock: the wallet is unlocked all the same, and is told
    for (const fs::path& copy : PreQuantumCopies()) fs::remove(copy); // the clock of this test stands still: the name is the same
    RecreateWalletWithoutQuantumKeys();
    wallet->m_quantum_keys = false;
    BOOST_REQUIRE(wallet->EncryptWallet("passphrase"));
    wallet->m_quantum_keys = true;
    fail_db->FailNextCommit();
    warnings.clear();
    BOOST_REQUIRE(wallet->Unlock("passphrase", &warnings));
    BOOST_REQUIRE_EQUAL(warnings.size(), 1U);
    BOOST_CHECK(warnings[0].original.starts_with("Post-quantum keys could not be added to the wallet"));
    BOOST_CHECK(!wallet->IsLocked());
    BOOST_CHECK(!fail_db->HasPendingFailure());
    BOOST_CHECK(WITH_LOCK(wallet->cs_wallet, return wallet->LacksQuantumKeys()));
    BOOST_CHECK(PreQuantumCopies().empty());
}

BOOST_FIXTURE_TEST_CASE(quantum_descriptor_write_failure, EncryptionFailureSetup)
{
    // Bells: the PQ descriptors that the wallet makes are saved in one database transaction.
    // When it fails, the wallet has none of them, in memory or on disk, and the next attempt works.
    const std::vector<unsigned char> seed_bytes{ParseHex(QUANTUM_SEED_HEX)};
    const CKeyingMaterial seed(seed_bytes.begin(), seed_bytes.end());
    const uint256 seed_id{pqhd::ComputeSeedID32AsUint256(std::span<const unsigned char, 32>{seed.data(), 32})};
    const std::vector<CWallet::QuantumDescriptorKind> kinds{
        {OutputType::QUANTUM, false, pq::kSchemePrefixMLDSA44},
        {OutputType::QUANTUM, true, pq::kSchemePrefixMLDSA44},
        {OutputType::QUANTUM, true, pq::kSchemePrefixMLDSA44}, // twice: made once
        {OutputType::QUANTUM, false, pq::kSchemePrefixMLDSA65},
    };
    // The scripts of the first keys of the three descriptors
    std::vector<CScript> scripts;
    for (const size_t i : {0, 1, 3}) {
        const WalletDescriptor w_desc{GenerateQuantumWalletDescriptor(seed_id, kinds[i].scheme, kinds[i].type, kinds[i].internal, nullptr)};
        FlatSigningProvider provider, out;
        provider.quantum_seeds.emplace(seed_id, seed);
        std::vector<CScript> expanded;
        BOOST_REQUIRE(w_desc.descriptor->Expand(0, provider, expanded, out));
        BOOST_REQUIRE_EQUAL(expanded.size(), 1U);
        scripts.push_back(expanded.at(0));
    }
    RecreateWalletWithoutQuantumKeys();
    const auto all_before{AllDescriptors(*wallet)};
    const size_t records_before{CountAllRecords(*fail_db)};
    LOCK(wallet->cs_wallet);

    enum class Failure { SeedWrite, KeysWrite, DescriptorWrite, ActiveWrite, SecondSeedWrite, LastKeysWrite, SecondActiveWrite, Commit };
    for (const auto failure : {Failure::SeedWrite, Failure::KeysWrite, Failure::DescriptorWrite, Failure::ActiveWrite, Failure::SecondSeedWrite, Failure::LastKeysWrite, Failure::SecondActiveWrite, Failure::Commit}) {
        std::string expected;
        switch (failure) {
        case Failure::SeedWrite:
            fail_db->FailNextWrite(DBKeys::WALLETDESCRIPTORQSEED);
            expected = "UpdateWithSigningProvider: writing descriptor PQ seed failed";
            break;
        case Failure::KeysWrite:
            fail_db->FailNextWrite(DBKeys::WALLETDESCRIPTORQCACHE);
            expected = "TopUpWithDB: writing cache items failed";
            break;
        case Failure::DescriptorWrite: // The write after the one of the key pool, which is not checked
            fail_db->FailNextWrite(DBKeys::WALLETDESCRIPTOR, /*match_skip_count=*/1);
            expected = "writing descriptor failed";
            break;
        case Failure::ActiveWrite:
            fail_db->FailNextWrite(DBKeys::ACTIVEEXTERNALSPK);
            expected = "writing active descriptor failed";
            break;
        case Failure::SecondSeedWrite: // After the first descriptor was made and taken into use
            fail_db->FailNextWrite(DBKeys::WALLETDESCRIPTORQSEED, /*match_skip_count=*/1);
            expected = "UpdateWithSigningProvider: writing descriptor PQ seed failed";
            break;
        case Failure::LastKeysWrite: // After two of them were
            fail_db->FailNextWrite(DBKeys::WALLETDESCRIPTORQCACHE, /*match_skip_count=*/2);
            expected = "TopUpWithDB: writing cache items failed";
            break;
        case Failure::SecondActiveWrite:
            fail_db->FailNextWrite(DBKeys::ACTIVEINTERNALSPK);
            expected = "writing active descriptor failed";
            break;
        case Failure::Commit: // After all of them were
            fail_db->FailNextCommit();
            expected = "the wallet database did not save the new PQ descriptors";
            break;
        }
        const auto failed{wallet->CreateQuantumScriptPubKeyMans(seed_id, seed, kinds, nullptr, CWallet::QuantumActivation::IF_NONE)};
        BOOST_REQUIRE(!failed);
        BOOST_CHECK_EQUAL(util::ErrorString(failed).original, expected);
        BOOST_CHECK(AllDescriptors(*wallet) == all_before);
        BOOST_CHECK_EQUAL(CountAllRecords(*fail_db), records_before);
        BOOST_CHECK(wallet->GetQuantumSeedIDs(/*active_only=*/false).empty());
        for (const bool internal : {false, true}) BOOST_CHECK(!wallet->GetScriptPubKeyMan(OutputType::QUANTUM, internal));
        for (const CScript& script : scripts) {
            BOOST_CHECK(!wallet->IsMine(script));
            BOOST_CHECK(wallet->GetScriptPubKeyMans(script).empty());
        }
    }

    // The next attempt makes them: three descriptors, and the first of each side gives the addresses.
    const auto made{wallet->CreateQuantumScriptPubKeyMans(seed_id, seed, kinds, nullptr, CWallet::QuantumActivation::IF_NONE)};
    BOOST_REQUIRE(made);
    BOOST_REQUIRE_EQUAL(made->size(), 3U);
    BOOST_CHECK_EQUAL(AllDescriptors(*wallet).size(), all_before.size() + 3);
    BOOST_CHECK_EQUAL(CountRecords(*fail_db, DBKeys::WALLETDESCRIPTOR), all_before.size() + 3);
    BOOST_CHECK_EQUAL(CountRecords(*fail_db, DBKeys::WALLETDESCRIPTORQSEED), 3U);
    BOOST_CHECK(wallet->GetScriptPubKeyMan(OutputType::QUANTUM, false) == &made->at(0).get());
    BOOST_CHECK(wallet->GetScriptPubKeyMan(OutputType::QUANTUM, true) == &made->at(1).get());
    BOOST_CHECK(made->at(0).get().GetQuantumScheme() == pq::kSchemePrefixMLDSA44);
    BOOST_CHECK(made->at(2).get().GetQuantumScheme() == pq::kSchemePrefixMLDSA65);
    for (size_t i{0}; i < scripts.size(); ++i) {
        const auto owners{wallet->GetScriptPubKeyMans(scripts[i])};
        BOOST_REQUIRE_EQUAL(owners.size(), 1U);
        BOOST_CHECK(*owners.begin() == &made->at(i).get());
    }
    // All of them exist now: nothing is made, and nothing is written.
    const size_t records_after{CountAllRecords(*fail_db)};
    const auto none{wallet->CreateQuantumScriptPubKeyMans(seed_id, seed, kinds, nullptr, CWallet::QuantumActivation::ALWAYS)};
    BOOST_REQUIRE(none);
    BOOST_CHECK(none->empty());
    BOOST_CHECK_EQUAL(CountAllRecords(*fail_db), records_after);
    BOOST_CHECK(wallet->GetScriptPubKeyMan(OutputType::QUANTUM, false) == &made->at(0).get());

    // The three ways of taking a new descriptor into use.
    const std::vector<CWallet::QuantumDescriptorKind> falcon{{OutputType::QUANTUM, false, pq::kSchemePrefixFalcon512}};
    const std::vector<CWallet::QuantumDescriptorKind> mldsa87{{OutputType::QUANTUM, false, pq::kSchemePrefixMLDSA87}, {OutputType::QUANTUM_HYBRID, true, pq::kSchemePrefixMLDSA87}};
    const auto not_active{wallet->CreateQuantumScriptPubKeyMans(seed_id, seed, falcon, nullptr, CWallet::QuantumActivation::IF_NONE)};
    BOOST_REQUIRE(not_active);
    BOOST_CHECK(wallet->GetScriptPubKeyMan(OutputType::QUANTUM, false) == &made->at(0).get());
    BOOST_CHECK(!wallet->CreateQuantumScriptPubKeyMans(seed_id, seed, mldsa87, nullptr, CWallet::QuantumActivation::ALWAYS)); // no HD key
    const auto hd_key{wallet->GetExtKey(*wallet->GetActiveHDPubKeysOfDefaultTypes().begin())};
    BOOST_REQUIRE(hd_key);
    const size_t active_records{CountRecords(*fail_db, DBKeys::ACTIVEEXTERNALSPK) + CountRecords(*fail_db, DBKeys::ACTIVEINTERNALSPK)};
    const auto never{wallet->CreateQuantumScriptPubKeyMans(seed_id, seed, mldsa87, &*hd_key, CWallet::QuantumActivation::NO)};
    BOOST_REQUIRE(never);
    BOOST_REQUIRE_EQUAL(never->size(), 2U);
    BOOST_CHECK(wallet->GetScriptPubKeyMan(OutputType::QUANTUM, false) == &made->at(0).get());
    BOOST_CHECK(!wallet->GetScriptPubKeyMan(OutputType::QUANTUM_HYBRID, true));
    BOOST_CHECK_EQUAL(CountRecords(*fail_db, DBKeys::ACTIVEEXTERNALSPK) + CountRecords(*fail_db, DBKeys::ACTIVEINTERNALSPK), active_records);
    const std::vector<CWallet::QuantumDescriptorKind> falcon1024{{OutputType::QUANTUM, false, pq::kSchemePrefixFalcon1024}};
    const auto always{wallet->CreateQuantumScriptPubKeyMans(seed_id, seed, falcon1024, nullptr, CWallet::QuantumActivation::ALWAYS)};
    BOOST_REQUIRE(always);
    BOOST_CHECK(wallet->GetScriptPubKeyMan(OutputType::QUANTUM, false) == &always->at(0).get());
    BOOST_CHECK(wallet->GetScriptPubKeyMan(OutputType::QUANTUM, true) == &made->at(1).get());
}

BOOST_FIXTURE_TEST_CASE(encrypt_wallet_new_quantum_keys_failure, QuantumEncryptionFailureSetup)
{
    // Bells: with the new keys of the usual address types, the PQ address types get descriptors
    // of a new seed, in the same database transaction. When the PQ part fails, the wallet goes on
    // with the descriptors it had, of every kind, and has nothing of the new ones.
    const std::vector<unsigned char> seed_bytes{ParseHex(QUANTUM_SEED_HEX)};
    const CKeyingMaterial seed(seed_bytes.begin(), seed_bytes.end());
    const uint256 seed_id{pqhd::ComputeSeedID32AsUint256(std::span<const unsigned char, 32>{seed.data(), 32})};
    const auto quantum_active{[&] {
        LOCK(wallet->cs_wallet);
        return std::pair{Assert(wallet->GetScriptPubKeyMan(OutputType::QUANTUM, false))->GetID(), Assert(wallet->GetScriptPubKeyMan(OutputType::QUANTUM, true))->GetID()};
    }};
    enum class Failure { SeedWrite, KeysWrite, SecondKeysWrite, ActiveWrite, SecondActiveWrite, Commit };
    for (const auto failure : {Failure::SeedWrite, Failure::KeysWrite, Failure::SecondKeysWrite, Failure::ActiveWrite, Failure::SecondActiveWrite, Failure::Commit}) {
        RecreateWalletWithoutQuantumKeys();
        {
            LOCK(wallet->cs_wallet);
            BOOST_REQUIRE(wallet->CreateQuantumScriptPubKeyMans(seed_id, seed, {{OutputType::QUANTUM, false, pq::kSchemePrefixMLDSA44}, {OutputType::QUANTUM, true, pq::kSchemePrefixMLDSA44}}, nullptr, CWallet::QuantumActivation::ALWAYS));
        }
        const auto active_before{ActiveDescriptors(*wallet)};
        const auto all_before{AllDescriptors(*wallet)};
        const auto quantum_before{quantum_active()};
        BOOST_REQUIRE_EQUAL(all_before.size(), 2 * OUTPUT_TYPES.size() + 2);
        BOOST_REQUIRE_EQUAL(CountRecords(*fail_db, DBKeys::WALLETDESCRIPTOR), all_before.size());
        BOOST_REQUIRE_EQUAL(CountRecords(*fail_db, DBKeys::WALLETDESCRIPTORQSEED), 2U);
        const size_t cache_records{CountRecords(*fail_db, DBKeys::WALLETDESCRIPTORQCACHE)};

        switch (failure) {
        case Failure::SeedWrite: // The new seed. The first two writes of this kind encrypt the seed it had.
            fail_db->FailNextWrite(DBKeys::WALLETDESCRIPTORCQSEED, /*match_skip_count=*/2);
            break;
        case Failure::KeysWrite: // The public keys of the first new descriptor
            fail_db->FailNextWrite(DBKeys::WALLETDESCRIPTORQCACHE);
            break;
        case Failure::SecondKeysWrite: // The public keys of the second, after the first was taken into use
            fail_db->FailNextWrite(DBKeys::WALLETDESCRIPTORQCACHE, /*match_skip_count=*/1);
            break;
        case Failure::ActiveWrite: // Taking the first into use, after those of the four usual address types
            fail_db->FailNextWrite(DBKeys::ACTIVEEXTERNALSPK, /*match_skip_count=*/OUTPUT_TYPES.size());
            break;
        case Failure::SecondActiveWrite: // Taking the second into use
            fail_db->FailNextWrite(DBKeys::ACTIVEINTERNALSPK, /*match_skip_count=*/OUTPUT_TYPES.size());
            break;
        case Failure::Commit: // After the commit of the encryption
            fail_db->FailNextCommit(/*skip_count=*/1);
            break;
        }
        BOOST_CHECK_EXCEPTION(wallet->EncryptWallet("passphrase"), std::runtime_error,
                              HasReason{"The wallet is encrypted and locked, but new keys could not be created for it ("});
        BOOST_CHECK(!fail_db->HasPendingFailure());

        // Encrypted and locked, with no seed left unencrypted
        BOOST_CHECK(wallet->HasEncryptionKeys());
        BOOST_CHECK(wallet->IsLocked());
        BOOST_CHECK_EQUAL(CountRecords(*fail_db, DBKeys::WALLETDESCRIPTORQSEED), 0U);
        BOOST_CHECK_EQUAL(CountRecords(*fail_db, DBKeys::WALLETDESCRIPTORCQSEED), 2U);
        BOOST_CHECK_EQUAL(CountRecords(*fail_db, DBKeys::WALLETDESCRIPTORKEY), 0U);

        // The usual address types have no new keys either
        BOOST_CHECK(ActiveDescriptors(*wallet) == active_before);

        // Nothing of the new descriptors, in memory or on disk
        BOOST_CHECK(AllDescriptors(*wallet) == all_before);
        BOOST_CHECK_EQUAL(CountRecords(*fail_db, DBKeys::WALLETDESCRIPTOR), all_before.size());
        BOOST_CHECK_EQUAL(CountRecords(*fail_db, DBKeys::WALLETDESCRIPTORQCACHE), cache_records);
        BOOST_CHECK(quantum_active() == quantum_before);
        {
            LOCK(wallet->cs_wallet);
            BOOST_CHECK(wallet->GetQuantumSeedIDs(/*active_only=*/false) == std::set<uint256>{seed_id});
        }

        // It gives PQ addresses from the descriptors it had
        BOOST_REQUIRE(wallet->Unlock("passphrase"));
        for (const bool internal : {false, true}) {
            const auto dest{internal ? wallet->GetNewChangeDestination(OutputType::QUANTUM) : wallet->GetNewDestination(OutputType::QUANTUM, "")};
            BOOST_REQUIRE(dest);
            LOCK(wallet->cs_wallet);
            const auto owners{wallet->GetScriptPubKeyMans(GetScriptForDestination(*dest))};
            BOOST_REQUIRE_EQUAL(owners.size(), 1U);
            BOOST_CHECK((*owners.begin())->GetID() == (internal ? quantum_before.second : quantum_before.first));
        }
        BOOST_CHECK(wallet->Lock());
    }
}

namespace {
//! An encrypted wallet that is reached through its RPC methods, with the scheduler that locks it again
struct UnlockRpcSetup : EncryptionFailureSetup {
    CScheduler scheduler;

    UnlockRpcSetup()
    {
        context.scheduler = &scheduler;
        BOOST_REQUIRE(AddWallet(context, wallet));
        BOOST_REQUIRE(wallet->EncryptWallet("passphrase"));
        BOOST_REQUIRE(wallet->IsLocked());
    }

    ~UnlockRpcSetup() { RemoveWallet(context, wallet, /*load_on_start=*/std::nullopt); }

    void WalletPassphrase(const std::string& passphrase, int64_t timeout)
    {
        JSONRPCRequest request;
        request.context = &context;
        request.params = UniValue{UniValue::VARR};
        request.params.push_back(passphrase);
        request.params.push_back(timeout);
        walletpassphrase().HandleRequest(request);
    }

    int64_t RelockTime() { return WITH_LOCK(wallet->cs_wallet, return wallet->nRelockTime); }

    size_t ScheduledTasks()
    {
        std::chrono::steady_clock::time_point first, last;
        return scheduler.getQueueInfo(first, last);
    }

    //! Run the tasks that are due within the given time
    void RunScheduler(std::chrono::seconds time)
    {
        scheduler.MockForward(time);
        scheduler.StopWhenDrained();
        scheduler.serviceQueue();
    }
};
} // namespace

BOOST_FIXTURE_TEST_CASE(walletpassphrase_failure_after_unlock, UnlockRpcSetup)
{
    const auto top_up_failed{HasReason{"Error during descriptors keypool top up. Cannot commit changes"}};

    // After unlocking, the call refills the key pool. When that fails the call reports the error,
    // and a wallet that was locked before must be locked again: no time was set for locking it.
    fail_db->FailNextCommit();
    BOOST_CHECK_EXCEPTION(WalletPassphrase("passphrase", 600), std::runtime_error, top_up_failed);
    BOOST_CHECK(wallet->IsLocked());
    BOOST_CHECK_EQUAL(RelockTime(), 0);
    BOOST_CHECK_EQUAL(ScheduledTasks(), 0U);

    // A wrong passphrase leaves it locked as well
    BOOST_CHECK_THROW(WalletPassphrase("wrong", 600), UniValue);
    BOOST_CHECK(wallet->IsLocked());
    BOOST_CHECK_EQUAL(ScheduledTasks(), 0U);

    // The same call works once the database does
    WalletPassphrase("passphrase", 600);
    BOOST_CHECK(!wallet->IsLocked());
    const int64_t relock_time{RelockTime()};
    BOOST_CHECK_EQUAL(relock_time, GetTime() + 600);
    BOOST_CHECK_EQUAL(ScheduledTasks(), 1U);

    // A wallet that is unlocked already stays unlocked until the time that was set for it, whether
    // the call that should have extended the time fails in the database or on the passphrase
    fail_db->FailNextCommit();
    BOOST_CHECK_EXCEPTION(WalletPassphrase("passphrase", 1200), std::runtime_error, top_up_failed);
    BOOST_CHECK_THROW(WalletPassphrase("wrong", 1200), UniValue);
    BOOST_CHECK(!wallet->IsLocked());
    BOOST_CHECK_EQUAL(RelockTime(), relock_time);
    BOOST_CHECK_EQUAL(ScheduledTasks(), 1U);

    RunScheduler(600s);
    BOOST_CHECK(wallet->IsLocked());
    BOOST_CHECK_EQUAL(RelockTime(), 0);
    BOOST_CHECK_EQUAL(ScheduledTasks(), 0U);
}

BOOST_FIXTURE_TEST_CASE(update_non_range_descriptor, TestingSetup)
{
    CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
    {
        LOCK(wallet.cs_wallet);
        wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        auto key{GenerateRandomKey()};
        auto desc_str{"combo(" + EncodeSecret(key) + ")"};
        FlatSigningProvider provider;
        std::string error;
        auto descs{Parse(desc_str, provider, error, /* require_checksum=*/ false)};
        auto& desc{descs.at(0)};
        WalletDescriptor w_desc{std::move(desc), 0, 0, 0, 0};
        BOOST_CHECK(wallet.AddWalletDescriptor(w_desc, provider, "", false));
        // Wallet should update the non-range descriptor successfully
        BOOST_CHECK(wallet.AddWalletDescriptor(w_desc, provider, "", false));
    }
}

BOOST_FIXTURE_TEST_CASE(scan_for_wallet_transactions, TestChain100Setup)
{
    // Cap last block file size, and mine new block in a new block file.
    CBlockIndex* oldTip = WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain().Tip());
    WITH_LOCK(::cs_main, m_node.chainman->m_blockman.GetBlockFileInfo(oldTip->GetBlockPos().nFile)->nSize = MAX_BLOCKFILE_SIZE);
    CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
    CBlockIndex* newTip = WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain().Tip());

    // Verify ScanForWalletTransactions fails to read an unknown start block.
    {
        CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
        {
            LOCK(wallet.cs_wallet);
            LOCK(Assert(m_node.chainman)->GetMutex());
            wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
            wallet.SetLastBlockProcessed(m_node.chainman->ActiveChain().Height(), m_node.chainman->ActiveChain().Tip()->GetBlockHash());
        }
        AddKey(wallet, coinbaseKey);
        WalletRescanReserver reserver(wallet);
        reserver.reserve();
        CWallet::ScanResult result = wallet.ScanForWalletTransactions(/*start_block=*/{}, /*start_height=*/0, /*max_height=*/{}, reserver, /*save_progress=*/false);
        BOOST_CHECK_EQUAL(result.status, CWallet::ScanResult::FAILURE);
        BOOST_CHECK(result.last_failed_block.IsNull());
        BOOST_CHECK(result.last_scanned_block.IsNull());
        BOOST_CHECK(!result.last_scanned_height);
        BOOST_CHECK_EQUAL(GetBalance(wallet).m_mine_immature, 0);
    }

    // Verify ScanForWalletTransactions picks up transactions in both the old
    // and new block files.
    {
        CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
        {
            LOCK(wallet.cs_wallet);
            LOCK(Assert(m_node.chainman)->GetMutex());
            wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
            wallet.SetLastBlockProcessed(newTip->nHeight, newTip->GetBlockHash());
        }
        AddKey(wallet, coinbaseKey);
        WalletRescanReserver reserver(wallet);
        std::chrono::steady_clock::time_point fake_time;
        reserver.setNow([&] { fake_time += 60s; return fake_time; });
        reserver.reserve();

        {
            CBlockLocator locator;
            BOOST_CHECK(WalletBatch{wallet.GetDatabase()}.ReadBestBlock(locator));
            BOOST_REQUIRE(!locator.IsNull());
            BOOST_CHECK(locator.vHave.front() == newTip->GetBlockHash());
        }

        CWallet::ScanResult result = wallet.ScanForWalletTransactions(/*start_block=*/oldTip->GetBlockHash(), /*start_height=*/oldTip->nHeight, /*max_height=*/{}, reserver, /*save_progress=*/true);
        BOOST_CHECK_EQUAL(result.status, CWallet::ScanResult::SUCCESS);
        BOOST_CHECK(result.last_failed_block.IsNull());
        BOOST_CHECK_EQUAL(result.last_scanned_block, newTip->GetBlockHash());
        BOOST_CHECK_EQUAL(*result.last_scanned_height, newTip->nHeight);
        BOOST_CHECK_EQUAL(GetBalance(wallet).m_mine_immature, 102 * COIN);

        {
            CBlockLocator locator;
            BOOST_CHECK(WalletBatch{wallet.GetDatabase()}.ReadBestBlock(locator));
            BOOST_REQUIRE(!locator.IsNull());
            BOOST_CHECK(locator.vHave.front() == newTip->GetBlockHash());
        }
    }

    // Prune the older block file.
    int file_number;
    {
        LOCK(cs_main);
        file_number = oldTip->GetBlockPos().nFile;
        Assert(m_node.chainman)->m_blockman.PruneOneBlockFile(file_number);
    }
    m_node.chainman->m_blockman.UnlinkPrunedFiles({file_number});

    // Verify ScanForWalletTransactions only picks transactions in the new block
    // file.
    {
        CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
        {
            LOCK(wallet.cs_wallet);
            LOCK(Assert(m_node.chainman)->GetMutex());
            wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
            wallet.SetLastBlockProcessed(m_node.chainman->ActiveChain().Height(), m_node.chainman->ActiveChain().Tip()->GetBlockHash());
        }
        AddKey(wallet, coinbaseKey);
        WalletRescanReserver reserver(wallet);
        reserver.reserve();
        CWallet::ScanResult result = wallet.ScanForWalletTransactions(/*start_block=*/oldTip->GetBlockHash(), /*start_height=*/oldTip->nHeight, /*max_height=*/{}, reserver, /*save_progress=*/false);
        BOOST_CHECK_EQUAL(result.status, CWallet::ScanResult::FAILURE);
        BOOST_CHECK_EQUAL(result.last_failed_block, oldTip->GetBlockHash());
        BOOST_CHECK_EQUAL(result.last_scanned_block, newTip->GetBlockHash());
        BOOST_CHECK_EQUAL(*result.last_scanned_height, newTip->nHeight);
        BOOST_CHECK_EQUAL(GetBalance(wallet).m_mine_immature, 100 * COIN);
    }

    // Prune the remaining block file.
    {
        LOCK(cs_main);
        file_number = newTip->GetBlockPos().nFile;
        Assert(m_node.chainman)->m_blockman.PruneOneBlockFile(file_number);
    }
    m_node.chainman->m_blockman.UnlinkPrunedFiles({file_number});

    // Verify ScanForWalletTransactions scans no blocks.
    {
        CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
        {
            LOCK(wallet.cs_wallet);
            LOCK(Assert(m_node.chainman)->GetMutex());
            wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
            wallet.SetLastBlockProcessed(m_node.chainman->ActiveChain().Height(), m_node.chainman->ActiveChain().Tip()->GetBlockHash());
        }
        AddKey(wallet, coinbaseKey);
        WalletRescanReserver reserver(wallet);
        reserver.reserve();
        CWallet::ScanResult result = wallet.ScanForWalletTransactions(/*start_block=*/oldTip->GetBlockHash(), /*start_height=*/oldTip->nHeight, /*max_height=*/{}, reserver, /*save_progress=*/false);
        BOOST_CHECK_EQUAL(result.status, CWallet::ScanResult::FAILURE);
        BOOST_CHECK_EQUAL(result.last_failed_block, newTip->GetBlockHash());
        BOOST_CHECK(result.last_scanned_block.IsNull());
        BOOST_CHECK(!result.last_scanned_height);
        BOOST_CHECK_EQUAL(GetBalance(wallet).m_mine_immature, 0);
    }
}

BOOST_FIXTURE_TEST_CASE(scan_for_wallet_transactions_abort, TestChain100Setup)
{
    CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
    uint256 genesis_hash;
    {
        LOCK(wallet.cs_wallet);
        LOCK(Assert(m_node.chainman)->GetMutex());
        wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        wallet.SetLastBlockProcessed(m_node.chainman->ActiveChain().Height(), m_node.chainman->ActiveChain().Tip()->GetBlockHash());
        genesis_hash = m_node.chainman->ActiveChain().Genesis()->GetBlockHash();
    }

    // An abort requested while no rescan is held is stale and must
    // not cancel a later scan.
    wallet.AbortRescan();
    WalletRescanReserver reserver(wallet);
    BOOST_CHECK(reserver.reserve());
    BOOST_CHECK(!wallet.IsAbortingRescan());

    // An abort requested after the reservation but before the scan starts
    // (e.g. while importdescriptors is still deriving keys) must cancel the
    // scan.
    wallet.AbortRescan();
    CWallet::ScanResult result = wallet.ScanForWalletTransactions(genesis_hash, /*start_height=*/0, /*max_height=*/{}, reserver, /*save_progress=*/false);
    BOOST_CHECK_EQUAL(result.status, CWallet::ScanResult::USER_ABORT);
    BOOST_CHECK(result.last_scanned_block.IsNull());
    BOOST_CHECK(!result.last_scanned_height);
    BOOST_CHECK(result.last_failed_block.IsNull());
}

// This test verifies that wallet settings can be added and removed
// concurrently, ensuring no race conditions occur during either process.
BOOST_FIXTURE_TEST_CASE(write_wallet_settings_concurrently, TestingSetup)
{
    auto chain = m_node.chain.get();
    const auto NUM_WALLETS{5};

    // Since we're counting the number of wallets, ensure we start without any.
    BOOST_REQUIRE(chain->getRwSetting("wallet").isNull());

    const auto& check_concurrent_wallet = [&](const auto& settings_function, int num_expected_wallets) {
        std::vector<std::thread> threads;
        threads.reserve(NUM_WALLETS);
        for (auto i{0}; i < NUM_WALLETS; ++i) threads.emplace_back(settings_function, i);
        for (auto& t : threads) t.join();

        auto wallets = chain->getRwSetting("wallet");
        BOOST_CHECK_EQUAL(wallets.getValues().size(), num_expected_wallets);
    };

    // Add NUM_WALLETS wallets concurrently, ensure we end up with NUM_WALLETS stored.
    check_concurrent_wallet([&chain](int i) {
        Assert(AddWalletSetting(*chain, strprintf("wallet_%d", i)));
    },
                            /*num_expected_wallets=*/NUM_WALLETS);

    // Remove NUM_WALLETS wallets concurrently, ensure we end up with 0 wallets.
    check_concurrent_wallet([&chain](int i) {
        Assert(RemoveWalletSetting(*chain, strprintf("wallet_%d", i)));
    },
                            /*num_expected_wallets=*/0);
}

static int64_t AddTx(ChainstateManager& chainman, CWallet& wallet, uint32_t lockTime, std::chrono::seconds mock_time, int64_t blockTime)
{
    CMutableTransaction tx;
    TxState state = TxStateInactive{};
    tx.nLockTime = lockTime;
    FakeNodeClock clock{mock_time};
    CBlockIndex* block = nullptr;
    if (blockTime > 0) {
        LOCK(cs_main);
        auto inserted = chainman.BlockIndex().emplace(std::piecewise_construct, std::make_tuple(GetRandHash()), std::make_tuple());
        assert(inserted.second);
        const uint256& hash = inserted.first->first;
        block = &inserted.first->second;
        block->nTime = blockTime;
        block->phashBlock = &hash;
        state = TxStateConfirmed{hash, block->nHeight, /*index=*/0};
    }
    return wallet.AddToWallet(MakeTransactionRef(tx), state, [&](CWalletTx& wtx, bool /* new_tx */) {
        // Assign wtx.m_state to simplify test and avoid the need to simulate
        // reorg events. Without this, AddToWallet asserts false when the same
        // transaction is confirmed in different blocks.
        wtx.m_state = state;
        return true;
    })->nTimeSmart;
}

// Simple test to verify assignment of CWalletTx::nSmartTime value. Could be
// expanded to cover more corner cases of smart time logic.
BOOST_AUTO_TEST_CASE(ComputeTimeSmart)
{
    // New transaction should use clock time if lower than block time.
    BOOST_CHECK_EQUAL(AddTx(*m_node.chainman, m_wallet, 1, 100s, 120), 100);

    // Test that updating existing transaction does not change smart time.
    BOOST_CHECK_EQUAL(AddTx(*m_node.chainman, m_wallet, 1, 200s, 220), 100);

    // New transaction should use clock time if there's no block time.
    BOOST_CHECK_EQUAL(AddTx(*m_node.chainman, m_wallet, 2, 300s, 0), 300);

    // New transaction should use block time if lower than clock time.
    BOOST_CHECK_EQUAL(AddTx(*m_node.chainman, m_wallet, 3, 420s, 400), 400);

    // New transaction should use latest entry time if higher than
    // min(block time, clock time).
    BOOST_CHECK_EQUAL(AddTx(*m_node.chainman, m_wallet, 4, 500s, 390), 400);

    // If there are future entries, new transaction should use time of the
    // newest entry that is no more than 300 seconds ahead of the clock time.
    BOOST_CHECK_EQUAL(AddTx(*m_node.chainman, m_wallet, 5, 50s, 600), 300);
}

void TestLoadWallet(const std::string& name, DatabaseFormat format, std::function<void(std::shared_ptr<CWallet>)> f)
{
    node::NodeContext node;
    auto chain{interfaces::MakeChain(node)};
    DatabaseOptions options;
    options.require_format = format;
    DatabaseStatus status;
    bilingual_str error;
    std::vector<bilingual_str> warnings;
    auto database{MakeWalletDatabase(name, options, status, error)};
    auto wallet{std::make_shared<CWallet>(chain.get(), "", std::move(database))};
    BOOST_CHECK_EQUAL(wallet->PopulateWalletFromDB(error, warnings), DBErrors::LOAD_OK);
    WITH_LOCK(wallet->cs_wallet, f(wallet));
}

BOOST_FIXTURE_TEST_CASE(LoadReceiveRequests, TestingSetup)
{
    for (DatabaseFormat format : DATABASE_FORMATS) {
        const std::string name{strprintf("receive-requests-%i", format)};
        TestLoadWallet(name, format, [](std::shared_ptr<CWallet> wallet) EXCLUSIVE_LOCKS_REQUIRED(wallet->cs_wallet) {
            BOOST_CHECK(!wallet->IsAddressPreviouslySpent(PKHash()));
            WalletBatch batch{wallet->GetDatabase()};
            BOOST_CHECK(batch.WriteAddressPreviouslySpent(PKHash(), true));
            BOOST_CHECK(batch.WriteAddressPreviouslySpent(ScriptHash(), true));
            BOOST_CHECK(wallet->SetAddressReceiveRequest(batch, PKHash(), "0", "val_rr00"));
            BOOST_CHECK(wallet->EraseAddressReceiveRequest(batch, PKHash(), "0"));
            BOOST_CHECK(wallet->SetAddressReceiveRequest(batch, PKHash(), "1", "val_rr10"));
            BOOST_CHECK(wallet->SetAddressReceiveRequest(batch, PKHash(), "1", "val_rr11"));
            BOOST_CHECK(wallet->SetAddressReceiveRequest(batch, ScriptHash(), "2", "val_rr20"));
        });
        TestLoadWallet(name, format, [](std::shared_ptr<CWallet> wallet) EXCLUSIVE_LOCKS_REQUIRED(wallet->cs_wallet) {
            BOOST_CHECK(wallet->IsAddressPreviouslySpent(PKHash()));
            BOOST_CHECK(wallet->IsAddressPreviouslySpent(ScriptHash()));
            auto requests = wallet->GetAddressReceiveRequests();
            auto erequests = {"val_rr11", "val_rr20"};
            BOOST_CHECK_EQUAL_COLLECTIONS(requests.begin(), requests.end(), std::begin(erequests), std::end(erequests));
            RunWithinTxn(wallet->GetDatabase(), /*process_desc=*/"test", [](WalletBatch& batch){
                BOOST_CHECK(batch.WriteAddressPreviouslySpent(PKHash(), false));
                BOOST_CHECK(batch.EraseAddressData(ScriptHash()));
                return true;
            });
        });
        TestLoadWallet(name, format, [](std::shared_ptr<CWallet> wallet) EXCLUSIVE_LOCKS_REQUIRED(wallet->cs_wallet) {
            BOOST_CHECK(!wallet->IsAddressPreviouslySpent(PKHash()));
            BOOST_CHECK(!wallet->IsAddressPreviouslySpent(ScriptHash()));
            auto requests = wallet->GetAddressReceiveRequests();
            auto erequests = {"val_rr11"};
            BOOST_CHECK_EQUAL_COLLECTIONS(requests.begin(), requests.end(), std::begin(erequests), std::end(erequests));
        });
    }
}

class ListCoinsTestingSetup : public TestChain100Setup
{
public:
    ListCoinsTestingSetup()
    {
        CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
        wallet = CreateSyncedWallet(*m_node.chain, WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()), coinbaseKey);
    }

    ~ListCoinsTestingSetup()
    {
        wallet.reset();
    }

    CWalletTx& AddTx(CRecipient recipient)
    {
        CTransactionRef tx;
        CCoinControl dummy;
        {
            auto res = CreateTransaction(*wallet, {recipient}, /*change_pos=*/std::nullopt, dummy);
            BOOST_CHECK(res);
            tx = res->tx;
        }
        wallet->CommitTransaction(tx);
        CMutableTransaction blocktx;
        {
            LOCK(wallet->cs_wallet);
            blocktx = CMutableTransaction(*wallet->mapWallet.at(tx->GetHash()).GetTx());
        }
        CreateAndProcessBlock({CMutableTransaction(blocktx)}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));

        LOCK(wallet->cs_wallet);
        LOCK(Assert(m_node.chainman)->GetMutex());
        wallet->SetLastBlockProcessed(wallet->GetLastBlockHeight() + 1, m_node.chainman->ActiveChain().Tip()->GetBlockHash());
        auto it = wallet->mapWallet.find(tx->GetHash());
        BOOST_CHECK(it != wallet->mapWallet.end());
        it->second.m_state = TxStateConfirmed{m_node.chainman->ActiveChain().Tip()->GetBlockHash(), m_node.chainman->ActiveChain().Height(), /*index=*/1};
        return it->second;
    }

    std::unique_ptr<CWallet> wallet;
};

BOOST_FIXTURE_TEST_CASE(ListCoinsTest, ListCoinsTestingSetup)
{
    std::string coinbaseAddress = coinbaseKey.GetPubKey().GetID().ToString();

    // The chain has 101 blocks and coinbase outputs mature after 30, so the
    // wallet starts with this many coins (Bitcoin: one), of 2 BEL each.
    const size_t MATURE_COINBASES{101 - COINBASE_MATURITY};

    // Confirm ListCoins initially returns these coins grouped under coinbaseKey
    // address.
    std::map<CTxDestination, std::vector<COutput>> list;
    {
        LOCK(wallet->cs_wallet);
        list = ListCoins(*wallet);
    }
    BOOST_CHECK_EQUAL(list.size(), 1U);
    BOOST_CHECK_EQUAL(std::get<PKHash>(list.begin()->first).ToString(), coinbaseAddress);
    BOOST_CHECK_EQUAL(list.begin()->second.size(), MATURE_COINBASES);

    // Check initial balance from the mature coinbase transactions.
    BOOST_CHECK_EQUAL(CAmount(MATURE_COINBASES) * 2 * COIN, WITH_LOCK(wallet->cs_wallet, return AvailableCoins(*wallet).GetTotalAmount()));

    // Add a transaction creating a change address, and confirm ListCoins still
    // returns the coin associated with the change address underneath the
    // coinbaseKey pubkey, even though the change address has a different
    // pubkey.
    AddTx(CRecipient{PubKeyDestination{{}}, 1 * COIN, /*subtract_fee=*/false});
    {
        LOCK(wallet->cs_wallet);
        list = ListCoins(*wallet);
    }
    BOOST_CHECK_EQUAL(list.size(), 1U);
    BOOST_CHECK_EQUAL(std::get<PKHash>(list.begin()->first).ToString(), coinbaseAddress);
    BOOST_CHECK_EQUAL(list.begin()->second.size(), MATURE_COINBASES + 1);

    // Lock all coins. Confirm number of available coins drops to 0.
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK_EQUAL(AvailableCoins(*wallet).Size(), MATURE_COINBASES + 1);
    }
    for (const auto& group : list) {
        for (const auto& coin : group.second) {
            LOCK(wallet->cs_wallet);
            wallet->LockCoin(coin.outpoint, /*persist=*/false);
        }
    }
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK_EQUAL(AvailableCoins(*wallet).Size(), 0U);
    }
    // Confirm ListCoins still returns same result as before, despite coins
    // being locked.
    {
        LOCK(wallet->cs_wallet);
        list = ListCoins(*wallet);
    }
    BOOST_CHECK_EQUAL(list.size(), 1U);
    BOOST_CHECK_EQUAL(std::get<PKHash>(list.begin()->first).ToString(), coinbaseAddress);
    BOOST_CHECK_EQUAL(list.begin()->second.size(), MATURE_COINBASES + 1);
}

void TestCoinsResult(ListCoinsTest& context, OutputType out_type, CAmount amount,
                     std::map<OutputType, size_t>& expected_coins_sizes)
{
    LOCK(context.wallet->cs_wallet);
    util::Result<CTxDestination> dest = Assert(context.wallet->GetNewDestination(out_type, ""));
    CWalletTx& wtx = context.AddTx(CRecipient{*dest, amount, /*fSubtractFeeFromAmount=*/true});
    CoinFilterParams filter;
    filter.skip_locked = false;
    CoinsResult available_coins = AvailableCoins(*context.wallet, nullptr, std::nullopt, filter);
    // Lock outputs so they are not spent in follow-up transactions
    for (uint32_t i = 0; i < wtx.GetTx()->vout.size(); i++) context.wallet->LockCoin({wtx.GetHash(), i}, /*persist=*/false);
    for (const auto& [type, size] : expected_coins_sizes) BOOST_CHECK_EQUAL(size, available_coins.coins[type].size());
}

BOOST_FIXTURE_TEST_CASE(BasicOutputTypesTest, ListCoinsTest)
{
    std::map<OutputType, size_t> expected_coins_sizes;
    for (const auto& out_type : OUTPUT_TYPES) { expected_coins_sizes[out_type] = 0U; }

    // Verify our wallet has the usable coinbase UTXOs before starting: with a
    // maturity of 30 blocks, 71 of them (Bitcoin: one). Each transaction below
    // spends one, and the block it is mined in makes another one mature.
    // These UTXOs are P2PK, so they should show up in the Other bucket
    expected_coins_sizes[OutputType::UNKNOWN] = 101 - COINBASE_MATURITY;
    CoinsResult available_coins = WITH_LOCK(wallet->cs_wallet, return AvailableCoins(*wallet));
    BOOST_CHECK_EQUAL(available_coins.Size(), expected_coins_sizes[OutputType::UNKNOWN]);
    BOOST_CHECK_EQUAL(available_coins.coins[OutputType::UNKNOWN].size(), expected_coins_sizes[OutputType::UNKNOWN]);

    // We will create a self transfer for each of the OutputTypes and
    // verify it is put in the correct bucket after running GetAvailablecoins
    //
    // For each OutputType, We expect 2 UTXOs in our wallet following the self transfer:
    //   1. One UTXO as the recipient
    //   2. One UTXO from the change, due to payment address matching logic

    for (const auto& out_type : OUTPUT_TYPES) {
        if (out_type == OutputType::UNKNOWN) continue;
        expected_coins_sizes[out_type] = 2U;
        TestCoinsResult(*this, out_type, 1 * COIN, expected_coins_sizes);
    }

    // Bells: a coin of the PQ output type is in the group of the PQ address types.
    // Its change goes to the usual type of the wallet.
    {
        LOCK(wallet->cs_wallet);
        FlatSigningProvider provider;
        std::string error;
        auto descs = Parse("qsh(pk(pqhdseed(" + QUANTUM_SEED_HEX + ")/10002h/1h/9h/0h/0h/*h))", provider, error, /*require_checksum=*/false);
        BOOST_REQUIRE_EQUAL(descs.size(), 1U);
        WalletDescriptor w_desc(std::move(descs.at(0)), 0, 0, 3, 0);
        auto spkm{wallet->AddWalletDescriptor(w_desc, provider, "", false)};
        BOOST_REQUIRE(spkm);
        wallet->AddActiveScriptPubKeyMan(spkm->get().GetID(), OutputType::QUANTUM, /*internal=*/false);
        BOOST_CHECK(wallet->GetScriptPubKeyMan(OutputType::QUANTUM, /*internal=*/false) == &spkm->get());
        BOOST_CHECK(wallet->GetActiveScriptPubKeyMans().contains(&spkm->get()));
    }
    expected_coins_sizes[OutputType::QUANTUM] = 1U;
    expected_coins_sizes[OutputType::QUANTUM_HYBRID] = 0U;
    expected_coins_sizes[OutputType::BECH32M] = 3U;
    TestCoinsResult(*this, OutputType::QUANTUM, 1 * COIN, expected_coins_sizes);
}

BOOST_FIXTURE_TEST_CASE(wallet_disableprivkeys, TestChain100Setup)
{
    const std::shared_ptr<CWallet> wallet = std::make_shared<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
    LOCK(wallet->cs_wallet);
    wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    wallet->SetWalletFlag(WALLET_FLAG_DISABLE_PRIVATE_KEYS);
    BOOST_CHECK(!wallet->GetNewDestination(OutputType::BECH32, ""));
}

// Explicit calculation which is used to test the wallet constant
// We get the same virtual size due to rounding(weight/4) for both use_max_sig values
static size_t CalculateNestedKeyhashInputSize(bool use_max_sig)
{
    // Generate ephemeral valid pubkey
    CKey key = GenerateRandomKey();
    CPubKey pubkey = key.GetPubKey();

    // Generate pubkey hash
    uint160 key_hash(Hash160(pubkey));

    // Create inner-script to enter into keystore. Key hash can't be 0...
    CScript inner_script = CScript() << OP_0 << std::vector<unsigned char>(key_hash.begin(), key_hash.end());

    // Create outer P2SH script for the output
    uint160 script_id(Hash160(inner_script));
    CScript script_pubkey = CScript() << OP_HASH160 << std::vector<unsigned char>(script_id.begin(), script_id.end()) << OP_EQUAL;

    // Add inner-script to key store and key to watchonly
    FillableSigningProvider keystore;
    keystore.AddCScript(inner_script);
    keystore.AddKeyPubKey(key, pubkey);

    // Fill in dummy signatures for fee calculation.
    SignatureData sig_data;

    if (!ProduceSignature(keystore, use_max_sig ? DUMMY_MAXIMUM_SIGNATURE_CREATOR : DUMMY_SIGNATURE_CREATOR, script_pubkey, sig_data)) {
        // We're hand-feeding it correct arguments; shouldn't happen
        assert(false);
    }

    CTxIn tx_in;
    UpdateInput(tx_in, sig_data);
    return (size_t)GetVirtualTransactionInputSize(tx_in);
}

BOOST_FIXTURE_TEST_CASE(dummy_input_size_test, TestChain100Setup)
{
    BOOST_CHECK_EQUAL(CalculateNestedKeyhashInputSize(false), DUMMY_NESTED_P2WPKH_INPUT_SIZE);
    BOOST_CHECK_EQUAL(CalculateNestedKeyhashInputSize(true), DUMMY_NESTED_P2WPKH_INPUT_SIZE);
}

bool malformed_descriptor(std::ios_base::failure e)
{
    std::string s(e.what());
    return s.find("Missing checksum") != std::string::npos;
}

BOOST_FIXTURE_TEST_CASE(wallet_descriptor_test, BasicTestingSetup)
{
    std::vector<unsigned char> malformed_record;
    VectorWriter vw{malformed_record, 0};
    vw << std::string("notadescriptor");
    vw << uint64_t{0};
    vw << int32_t{0};
    vw << int32_t{0};
    vw << int32_t{1};

    SpanReader vr{malformed_record};
    std::optional<WalletDescriptor> w_desc;
    BOOST_CHECK_EXCEPTION(w_desc.emplace(WalletDescriptor::FromStream(deserialize, vr)), std::ios_base::failure, malformed_descriptor);
}

//! Test CWallet::CreateNew() and its behavior handling potential race
//! conditions if it's called the same time an incoming transaction shows up in
//! the mempool or a new block.
//!
//! It isn't possible to verify there aren't race condition in every case, so
//! this test just checks two specific cases and ensures that timing of
//! notifications in these cases doesn't prevent the wallet from detecting
//! transactions.
//!
//! In the first case, block and mempool transactions are created before the
//! wallet is loaded, but notifications about these transactions are delayed
//! until after it is loaded. The notifications are superfluous in this case, so
//! the test verifies the transactions are detected before they arrive.
//!
//! In the second case, block and mempool transactions are created after the
//! wallet rescan and notifications are immediately synced, to verify the wallet
//! must already have a handler in place for them, and there's no gap after
//! rescanning where new transactions in new blocks could be lost.
BOOST_FIXTURE_TEST_CASE(CreateWallet, TestChain100Setup)
{
    m_args.ForceSetArg("-unsafesqlitesync", "1");
    // Create new wallet with known key and unload it.
    WalletContext context;
    context.args = &m_args;
    context.chain = m_node.chain.get();
    auto wallet = TestCreateWallet(context);
    CKey key = GenerateRandomKey();
    AddKey(*wallet, key);
    TestUnloadWallet(std::move(wallet));


    // Add log hook to detect AddToWallet events from rescans, blockConnected,
    // and transactionAddedToMempool notifications
    int addtx_count = 0;
    DebugLogHelper addtx_counter("[default wallet] AddToWallet", [&](const std::string* s) {
        if (s) ++addtx_count;
        return false;
    });


    bool rescan_completed = false;
    DebugLogHelper rescan_check("[default wallet] Rescan completed", [&](const std::string* s) {
        if (s) rescan_completed = true;
        return false;
    });


    // Block the queue to prevent the wallet receiving blockConnected and
    // transactionAddedToMempool notifications, and create block and mempool
    // transactions paying to the wallet
    std::promise<void> promise;
    m_node.validation_signals->CallFunctionInValidationInterfaceQueue([&promise] {
        promise.get_future().wait();
    });
    std::string error;
    m_coinbase_txns.push_back(CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey())).vtx[0]);
    auto block_tx = TestSimpleSpend(*m_coinbase_txns[0], 0, coinbaseKey, GetScriptForRawPubKey(key.GetPubKey()));
    m_coinbase_txns.push_back(CreateAndProcessBlock({block_tx}, GetScriptForRawPubKey(coinbaseKey.GetPubKey())).vtx[0]);
    auto mempool_tx = TestSimpleSpend(*m_coinbase_txns[1], 0, coinbaseKey, GetScriptForRawPubKey(key.GetPubKey()));
    BOOST_CHECK(m_node.chain->broadcastTransaction(MakeTransactionRef(mempool_tx), DEFAULT_TRANSACTION_MAXFEE, node::TxBroadcast::MEMPOOL_NO_BROADCAST, error));


    // Reload wallet and make sure new transactions are detected despite events
    // being blocked
    // Loading will also ask for current mempool transactions
    wallet = TestLoadWallet(context);
    BOOST_CHECK(rescan_completed);
    // AddToWallet events for block_tx and mempool_tx (x2)
    BOOST_CHECK_EQUAL(addtx_count, 3);
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK(wallet->mapWallet.contains(block_tx.GetHash()));
        BOOST_CHECK(wallet->mapWallet.contains(mempool_tx.GetHash()));
    }


    // Unblock notification queue and make sure stale blockConnected and
    // transactionAddedToMempool events are processed
    promise.set_value();
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    // AddToWallet events for block_tx and mempool_tx events are counted a
    // second time as the notification queue is processed
    BOOST_CHECK_EQUAL(addtx_count, 5);


    TestUnloadWallet(std::move(wallet));


    // Load wallet again, this time creating new block and mempool transactions
    // paying to the wallet as the wallet finishes loading and syncing the
    // queue so the events have to be handled immediately. Releasing the wallet
    // lock during the sync is a little artificial but is needed to avoid a
    // deadlock during the sync and simulates a new block notification happening
    // as soon as possible.
    addtx_count = 0;
    auto handler = HandleLoadWallet(context, [&](std::unique_ptr<interfaces::Wallet> wallet) {
            BOOST_CHECK(rescan_completed);
            m_coinbase_txns.push_back(CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey())).vtx[0]);
            block_tx = TestSimpleSpend(*m_coinbase_txns[2], 0, coinbaseKey, GetScriptForRawPubKey(key.GetPubKey()));
            m_coinbase_txns.push_back(CreateAndProcessBlock({block_tx}, GetScriptForRawPubKey(coinbaseKey.GetPubKey())).vtx[0]);
            mempool_tx = TestSimpleSpend(*m_coinbase_txns[3], 0, coinbaseKey, GetScriptForRawPubKey(key.GetPubKey()));
            BOOST_CHECK(m_node.chain->broadcastTransaction(MakeTransactionRef(mempool_tx), DEFAULT_TRANSACTION_MAXFEE, node::TxBroadcast::MEMPOOL_NO_BROADCAST, error));
            m_node.validation_signals->SyncWithValidationInterfaceQueue();
        });
    wallet = TestLoadWallet(context);
    // Since mempool transactions are requested at the end of loading, there will
    // be 2 additional AddToWallet calls, one from the previous test, and a duplicate for mempool_tx
    BOOST_CHECK_EQUAL(addtx_count, 2 + 2);
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK(wallet->mapWallet.contains(block_tx.GetHash()));
        BOOST_CHECK(wallet->mapWallet.contains(mempool_tx.GetHash()));
    }


    TestUnloadWallet(std::move(wallet));
}

BOOST_FIXTURE_TEST_CASE(CreateWalletWithoutChain, BasicTestingSetup)
{
    WalletContext context;
    context.args = &m_args;
    auto wallet = TestCreateWallet(context);
    BOOST_CHECK(wallet);
    WaitForDeleteWallet(std::move(wallet));
}

BOOST_FIXTURE_TEST_CASE(RemoveTxs, TestChain100Setup)
{
    m_args.ForceSetArg("-unsafesqlitesync", "1");
    WalletContext context;
    context.args = &m_args;
    context.chain = m_node.chain.get();
    auto wallet = TestCreateWallet(context);
    CKey key = GenerateRandomKey();
    AddKey(*wallet, key);

    m_coinbase_txns.push_back(CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey())).vtx[0]);
    auto block_tx = TestSimpleSpend(*m_coinbase_txns[0], 0, coinbaseKey, GetScriptForRawPubKey(key.GetPubKey()));
    CreateAndProcessBlock({block_tx}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));

    m_node.validation_signals->SyncWithValidationInterfaceQueue();

    {
        auto block_hash = block_tx.GetHash();
        auto prev_tx = m_coinbase_txns[0];

        LOCK(wallet->cs_wallet);
        BOOST_CHECK(wallet->HasWalletSpend(prev_tx));
        BOOST_CHECK(wallet->mapWallet.contains(block_hash));

        std::vector<Txid> vHashIn{ block_hash };
        BOOST_CHECK(wallet->RemoveTxs(vHashIn));

        BOOST_CHECK(!wallet->HasWalletSpend(prev_tx));
        BOOST_CHECK(!wallet->mapWallet.contains(block_hash));
    }

    TestUnloadWallet(std::move(wallet));
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace wallet
