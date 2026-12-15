// Copyright (c) 2026-present The Bells Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <key.h>
#include <key_io.h>
#include <node/interface_ui.h>
#include <outputtype.h>
#include <pq/pq_key.h>
#include <pq/pqhd_kdf.h>
#include <pq/pqhd_keygen.h>
#include <script/descriptor.h>
#include <script/script.h>
#include <script/solver.h>
#include <test/util/common.h>
#include <test/util/logging.h>
#include <test/util/setup_common.h>
#include <test/util/txmempool.h>
#include <tinyformat.h>
#include <util/btcsignals.h>
#include <util/strencodings.h>
#include <util/translation.h>
#include <wallet/coincontrol.h>
#include <wallet/context.h>
#include <wallet/crypter.h>
#include <wallet/export.h>
#include <wallet/quantum.h>
#include <wallet/scriptpubkeyman.h>
#include <wallet/spend.h>
#include <wallet/test/util.h>
#include <wallet/transaction.h>
#include <wallet/wallet.h>
#include <wallet/walletdb.h>
#include <wallet/walletutil.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <map>
#include <ostream>
#include <set>
#include <string>

namespace wallet {
namespace {
/** An HD key from fixed bytes. */
CExtKey MasterKey()
{
    const std::vector<std::byte> seed(32, std::byte{0x42});
    CExtKey key;
    key.SetSeed(seed);
    return key;
}

CKeyingMaterial Seed(unsigned char first)
{
    CKeyingMaterial seed(32);
    for (size_t i{0}; i < seed.size(); ++i) seed[i] = static_cast<unsigned char>(first + i);
    return seed;
}

uint256 SeedID(const CKeyingMaterial& seed)
{
    return pqhd::ComputeSeedID32AsUint256(std::span<const unsigned char, 32>{seed.data(), 32});
}

/** A PQ public key of a seed, derived here step by step and not by a descriptor. */
std::vector<unsigned char> PublicKey(const CKeyingMaterial& seed, uint32_t purpose, uint32_t coin, uint32_t scheme, uint32_t change, uint32_t index)
{
    constexpr uint32_t H{0x80000000U};
    const std::array<uint32_t, 6> path{H | purpose, H | coin, H | scheme, H | 0, H | change, H | index};
    const pqhd::Node master{pqhd::MakeMasterNode(std::span<const unsigned char, 32>{seed.data(), 32})};
    const auto leaf{pqhd::DerivePath(master, path)};
    BOOST_REQUIRE(leaf);
    const auto material{pqhd::DeriveLeafMaterialV1(leaf->node_secret, path)};
    BOOST_REQUIRE(material);
    const auto key{QuantumKey::FromKeyMaterial(material->scheme_id, material->stream_key.Span())};
    BOOST_REQUIRE(key);
    const auto bytes{key->GetPubKey().Bytes()};
    return {bytes.begin(), bytes.end()};
}

/** The script of that key. */
CScript KeyScript(const CKeyingMaterial& seed, uint32_t purpose, uint32_t coin, uint32_t scheme, uint32_t change, uint32_t index)
{
    return CScript() << PublicKey(seed, purpose, coin, scheme, change, index) << OP_CHECKSIG;
}

//! A wallet on regtest, where the PQ output type is in force from the first block, or on another chain.
struct QuantumWalletSetup : TestingSetup {
    WalletContext context;
    std::shared_ptr<CWallet> wallet;

    explicit QuantumWalletSetup(ChainType chain = ChainType::REGTEST, bool with_quantum_keys = false) : TestingSetup{chain}
    {
        context.args = &m_args;
        m_args.ForceSetArg("-keypool", "3");
        context.chain = m_node.chain.get();
        if (with_quantum_keys) {
            wallet = TestCreateWallet(CreateMockableWalletDatabase(), context, WALLET_FLAG_DESCRIPTORS);
            return;
        }
        // A wallet without PQ keys, as 3.x made it
        wallet = TestCreateWalletWithoutQuantumKeys(CreateMockableWalletDatabase(), context);
        LOCK(wallet->cs_wallet);
        BOOST_REQUIRE(wallet->GetQuantumSeedIDs(/*active_only=*/false).empty());
    }

    ~QuantumWalletSetup() { TestUnloadWallet(std::move(wallet)); }
};

//! A wallet as it is created now, on regtest and on the main network.
struct NewWalletSetup : QuantumWalletSetup {
    explicit NewWalletSetup(ChainType chain = ChainType::REGTEST) : QuantumWalletSetup{chain, /*with_quantum_keys=*/true} {}
};
struct MainNetNewWalletSetup : NewWalletSetup {
    MainNetNewWalletSetup() : NewWalletSetup{ChainType::MAIN} {}
};

//! A wallet on the main network, where the deployment quantum_bells has no schedule yet.
struct MainNetQuantumWalletSetup : QuantumWalletSetup {
    MainNetQuantumWalletSetup() : QuantumWalletSetup{ChainType::MAIN} {}
};
} // namespace

BOOST_AUTO_TEST_SUITE(quantum_wallet_tests)

BOOST_AUTO_TEST_CASE(quantum_restore_warnings)
{
    for (const bool has_quantum : {false, true}) {
        for (const bool encrypted : {false, true}) {
            for (const std::optional<int> height : {std::optional<int>{}, std::optional<int>{0}, std::optional<int>{123}}) {
                for (const bool pruned : {false, true}) {
                    std::vector<bilingual_str> warnings{Untranslated("existing")};
                    QuantumRestoreInfo{has_quantum, encrypted, height, pruned}.AppendWarnings(warnings);
                    BOOST_CHECK_EQUAL(warnings.front().original, "existing");
                    size_t next{1};
                    if (has_quantum && encrypted) {
                        const std::string command{height ? strprintf("\"rescanblockchain %d\"", *height) : "\"rescanblockchain\"; without a height it scans the whole blockchain."};
                        BOOST_CHECK(warnings.at(next++).original.find("unlock the wallet, then run " + command) != std::string::npos);
                        if (pruned) BOOST_CHECK(warnings.at(next++).original.find("use a node that still has them") != std::string::npos);
                    }
                    if (has_quantum) BOOST_CHECK(warnings.at(next++).original.find("may be missing. To find them, note the selected schemes, select that scheme (\"setquantumscheme\"), refill its key pool (\"keypoolrefill\")") != std::string::npos);
                    BOOST_CHECK_EQUAL(warnings.size(), next);
                }
            }
        }
    }
}

BOOST_FIXTURE_TEST_CASE(quantum_restore_at_genesis, TestingSetup)
{
    WalletContext context;
    context.args = &m_args;
    context.chain = m_node.chain.get();
    m_args.ForceSetArg("-keypool", "3");
    auto wallet{TestCreateWallet(context)};
    BOOST_REQUIRE(wallet->EncryptWallet("passphrase"));
    BOOST_REQUIRE(context.chain->getHeight() == 0);
    // Both locators resolve to height zero. Only one actually contains genesis.
    for (const bool empty : {false, true}) {
        const std::string name{empty ? "empty_locator" : "genesis_locator"};
        const fs::path backup{GetWalletDir() / fs::u8path(name + ".bak")};
        if (empty) {
            BOOST_REQUIRE(WalletBatch(wallet->GetDatabase()).WriteBestBlock(CBlockLocator{}));
            BOOST_REQUIRE(wallet->GetDatabase().Backup(fs::PathToString(backup)));
        } else {
            BOOST_REQUIRE(wallet->BackupWallet(fs::PathToString(backup)));
        }
        DatabaseStatus status;
        bilingual_str error;
        std::vector<bilingual_str> warnings;
        auto restored{RestoreWallet(context, backup, name, std::nullopt, status, error, warnings)};
        BOOST_REQUIRE_MESSAGE(restored, error.original);
        BOOST_REQUIRE_EQUAL(warnings.size(), 2U);
        BOOST_CHECK(warnings[0].original.find(empty ? "\"rescanblockchain\"" : "\"rescanblockchain 0\"") != std::string::npos);
        BOOST_CHECK(RemoveWallet(context, restored, std::nullopt));
        TestUnloadWallet(std::move(restored));
    }
    TestUnloadWallet(std::move(wallet));
}

BOOST_FIXTURE_TEST_CASE(quantum_scheme_backup_advice, NewWalletSetup)
{
    LOCK(wallet->cs_wallet);
    int messages{0};
    DebugLogHelper log{"Post-quantum keys of the scheme falcon-512 were added.", [&](const std::string* line) {
        if (line) ++messages;
        return false;
    }};
    const std::vector<std::pair<OutputType, uint8_t>> schemes{
        {OutputType::QUANTUM, pq::kSchemePrefixFalcon512},
        {OutputType::QUANTUM_HYBRID, pq::kSchemePrefixFalcon512},
    };
    std::set<uint8_t> added;
    BOOST_REQUIRE(wallet->SetActiveQuantumSchemes(schemes, &added));
    BOOST_CHECK(added == std::set<uint8_t>{pq::kSchemePrefixFalcon512});
    BOOST_CHECK_EQUAL(messages, 1);
    added.clear();
    BOOST_REQUIRE(wallet->SetActiveQuantumSchemes(schemes, &added));
    BOOST_CHECK(added.empty());
    BOOST_CHECK_EQUAL(messages, 1);
}

BOOST_FIXTURE_TEST_CASE(imported_qsh_spend_size, NewWalletSetup)
{
    CCoinControl control;
    auto& provider{control.m_external_provider};
    std::vector<CPubKey> keys;
    for (int i{0}; i < 20; ++i) keys.push_back(GenerateRandomKey().GetPubKey());
    provider.pubkeys.emplace(keys[0].GetID(), keys[0]);
    const CScript p2wpkh{GetScriptForDestination(WitnessV0KeyHash{keys[0]})};
    const CScript multi{GetScriptForMultisig(1, keys)};
    provider.scripts.emplace(CScriptID{multi}, multi);
    CMutableTransaction tx;
    tx.vin.emplace_back(COutPoint{Txid{}, 0});
    tx.vout.emplace_back(COIN / 2, p2wpkh);
    tx.vout.emplace_back(COIN / 3, p2wpkh);

    const auto check = [&](const CScript& script, int weight, int vsize, int input_size) {
        const CTxOut prevout{COIN, script};
        const auto size{CalculateMaximumSignedTxSize(CTransaction{tx}, wallet.get(), {prevout}, &control)};
        const auto solving{wallet->GetSolvingProvider(script)};
        const auto input{CalculateMaximumSignedInputSize(wallet->chain(), prevout, {}, solving ? solving.get() : &provider, /*can_grind_r=*/true, &control)};
        BOOST_CHECK_EQUAL(size.weight, weight);
        BOOST_CHECK_EQUAL(size.vsize, vsize);
        BOOST_CHECK_EQUAL(input, input_size);
    };
    // Sizes measured before accounting for qsh sigops.
    check(p2wpkh, 561, 141, 68);
    check(GetScriptForDestination(WitnessV0ScriptHash{multi}), 1215, 304, 232);
    check(GetScriptForDestination(*Assert(wallet->GetNewDestination(OutputType::QUANTUM, ""))), 4199, 1050, 978);
    check(GetScriptForDestination(*Assert(wallet->GetNewDestination(OutputType::QUANTUM_HYBRID, ""))), 4306, 1077, 1004);

    const auto qsh = [&](const CScript& script) {
        provider.scripts.emplace(CScriptID{script}, script);
        return GetScriptForDestination(WitnessV2ScriptHash{script});
    };
    check(qsh(GetScriptForRawPubKey(keys[0])), 563, 141, 69);
    check(qsh(multi), 1215, 800, 800);
    const auto falcon{PublicKey(Seed(0x20), 10002, 1, 7, 0, 0)};
    for (bool first : {true, false}) {
        CScript script;
        script << OP_1;
        if (first) script << falcon;
        for (int i{0}; i < 16; ++i) script << ToByteVector(keys[i]);
        if (!first) script << falcon;
        check(qsh(script << 17 << OP_CHECKMULTISIG), 2578, 800, 800);
    }

    // Supply a qsh weight one unit below the descriptor maximum.
    control.SetInputWeight(tx.vin[0].prevout, 924);
    tx.vin.emplace_back(COutPoint{Txid{}, 1});
    tx.vout[0].scriptPubKey = GetScriptForDestination(PKHash{keys[0]});
    const std::vector<CTxOut> prevouts{{COIN, qsh(multi)}, {COIN, GetScriptForDestination(WitnessV0ScriptHash{multi})}};
    const auto size{CalculateMaximumSignedTxSize(CTransaction{tx}, wallet.get(), prevouts, &control)};
    // 924 supplied + 925 for P2WSH + 302 for the header, counts, marker, flag and outputs.
    BOOST_CHECK_EQUAL(size.weight, 2151);
    // The sigop floor is 800 vB for qsh, 100 for P2WSH and 20 for the P2PKH output.
    BOOST_CHECK_EQUAL(size.vsize, 920);
    for (auto& input : tx.vin) input.scriptWitness.stack.push_back(ToByteVector(multi));
    BOOST_CHECK_EQUAL(GetSignedTxVirtualSize(wallet->chain(), CTransaction{tx}, prevouts), size.vsize);

    // At 100 bytes per sigop even the two P2PKH outputs cost more
    // than their serialized size. The difference comes out of change.
    control.Select(tx.vin[0].prevout).SetTxOut(prevouts[0]);
    control.m_allow_other_inputs = false;
    control.m_feerate.emplace(1000);
    control.destChange = PKHash{keys[1]};
    const auto restore{MockBytesPerSigOp(100)};
    const auto funded{CreateTransaction(*wallet, {{PKHash{keys[0]}, COIN / 2, false}}, std::nullopt, control, /*sign=*/false)};
    BOOST_REQUIRE(funded);
    BOOST_CHECK_EQUAL(funded->fee, 4200);
}

BOOST_FIXTURE_TEST_CASE(scheme_names, BasicTestingSetup)
{
    BOOST_CHECK_EQUAL(DEFAULT_QUANTUM_SCHEME, 9);
    const std::vector<std::pair<uint8_t, std::string>> names{{7, "falcon-512"}, {8, "falcon-1024"}, {9, "ml-dsa-44"}, {10, "ml-dsa-65"}, {11, "ml-dsa-87"}};
    for (const auto& [prefix, name] : names) {
        BOOST_CHECK_EQUAL(QuantumSchemeName(prefix), name);
        BOOST_CHECK(ParseQuantumScheme(name) == prefix);
        BOOST_CHECK(ParseQuantumScheme(ToUpper(name)) == prefix);
        std::string plain;
        for (const char ch : name) if (ch != '-') plain.push_back(ch);
        BOOST_CHECK(ParseQuantumScheme(plain) == prefix);
        BOOST_CHECK(ParseQuantumScheme(util::ToString(int{prefix})) == prefix);
    }
    BOOST_CHECK(ParseQuantumScheme("Falcon-512") == 7);
    BOOST_CHECK(ParseQuantumScheme("ML_DSA 87") == 11);
    BOOST_CHECK(ParseQuantumScheme("09") == 9);
    for (const std::string bad : {"", "-", "falcon", "falcon-513", "ml-dsa", "ml-dsa-4", "ml-dsa-444", "dilithium2", "6", "12", "0", "256", "265", "9x", "0x09", "-9", "1-1", "1 1", " 9", "9 ", "+9", "1_0"}) {
        BOOST_CHECK_MESSAGE(!ParseQuantumScheme(bad), bad);
    }
    BOOST_CHECK_EQUAL(QuantumSchemeName(6), "unknown");
    BOOST_CHECK_EQUAL(QuantumSchemeName(12), "unknown");
    BOOST_CHECK_EQUAL(FormatAllQuantumSchemes(), "\"falcon-512\", \"falcon-1024\", \"ml-dsa-44\", \"ml-dsa-65\", \"ml-dsa-87\"");
}

static void CheckGenerated(uint32_t coin)
{
    const CKeyingMaterial seed{Seed(0x20)};
    const std::string id{SeedID(seed).ToString()};
    const CExtPubKey xpub{MasterKey().Neuter()};
    // The extended key is written with the prefix of the chain.
    const std::string XPUB{EncodeExtPubKey(xpub)};
    const std::string c{util::ToString(coin)};

    struct Case {
        OutputType type;
        uint8_t scheme;
        bool internal;
        std::string expected;
    };
    const std::vector<Case> cases{
        {OutputType::QUANTUM, 9, false, "qsh(pk(pqhd(" + id + ")/10002h/" + c + "h/9h/0h/0h/*h))"},
        {OutputType::QUANTUM, 9, true, "qsh(pk(pqhd(" + id + ")/10002h/" + c + "h/9h/0h/1h/*h))"},
        {OutputType::QUANTUM, 7, false, "qsh(pk(pqhd(" + id + ")/10002h/" + c + "h/7h/0h/0h/*h))"},
        {OutputType::QUANTUM, 11, true, "qsh(pk(pqhd(" + id + ")/10002h/" + c + "h/11h/0h/1h/*h))"},
        {OutputType::QUANTUM_HYBRID, 9, false, "qsh(and(" + XPUB + "/10003h/" + c + "h/0h/0/*,pqhd(" + id + ")/10003h/" + c + "h/9h/0h/0h/*h))"},
        {OutputType::QUANTUM_HYBRID, 8, true, "qsh(and(" + XPUB + "/10003h/" + c + "h/0h/1/*,pqhd(" + id + ")/10003h/" + c + "h/8h/0h/1h/*h))"},
    };
    for (const Case& test : cases) {
        const WalletDescriptor w_desc{GenerateQuantumWalletDescriptor(SeedID(seed), test.scheme, test.type, test.internal, &xpub)};
        BOOST_CHECK_EQUAL(w_desc.descriptor->ToString(), test.expected + "#" + GetDescriptorChecksum(test.expected));
        BOOST_CHECK(w_desc.descriptor->GetOutputType() == test.type);
        BOOST_CHECK(w_desc.descriptor->IsRange());
        BOOST_CHECK_EQUAL(w_desc.GetStart(), 0);
        BOOST_CHECK_EQUAL(w_desc.GetEnd(), 0);
        BOOST_CHECK_EQUAL(w_desc.GetNext(), 0);
    }
    // The plain type does not use the HD key.
    BOOST_CHECK_EQUAL(GenerateQuantumWalletDescriptor(SeedID(seed), 9, OutputType::QUANTUM, false, nullptr).descriptor->ToString(),
                      cases[0].expected + "#" + GetDescriptorChecksum(cases[0].expected));
}

BOOST_FIXTURE_TEST_CASE(generated_descriptors_main, BasicTestingSetup) { CheckGenerated(762); }
BOOST_FIXTURE_TEST_CASE(generated_descriptors_regtest, RegTestingSetup) { CheckGenerated(1); }

BOOST_FIXTURE_TEST_CASE(setup_and_query, QuantumWalletSetup)
{
    const CKeyingMaterial seed{Seed(0x30)};
    const uint256 seed_id{SeedID(seed)};
    LOCK(wallet->cs_wallet);

    BOOST_CHECK(wallet->GetQuantumSeedIDs(/*active_only=*/false).empty());
    BOOST_CHECK(wallet->GetQuantumSeedIDs(/*active_only=*/true).empty());
    BOOST_CHECK(!wallet->GetQuantumSeed(seed_id));
    for (const OutputType type : QUANTUM_OUTPUT_TYPES) {
        for (const bool internal : {false, true}) BOOST_CHECK(!wallet->GetActiveQuantumScheme(type, internal));
    }
    const size_t descriptors_before{wallet->GetAllScriptPubKeyMans().size()};

    // What cannot be created.
    BOOST_CHECK_EQUAL(util::ErrorString(wallet->SetupQuantumScriptPubKeyMan(seed_id, Seed(0x31), 9, OutputType::QUANTUM, false, nullptr)).original,
                      "The seed of PQ keys does not have the given id");
    BOOST_CHECK_EQUAL(util::ErrorString(wallet->SetupQuantumScriptPubKeyMan(seed_id, CKeyingMaterial(31, 1), 9, OutputType::QUANTUM, false, nullptr)).original,
                      "The seed of PQ keys does not have the given id");
    BOOST_CHECK_EQUAL(util::ErrorString(wallet->SetupQuantumScriptPubKeyMan(seed_id, seed, 9, OutputType::QUANTUM_HYBRID, false, nullptr)).original,
                      "An HD key is needed for the address type quantum-hybrid");
    BOOST_CHECK_EQUAL(wallet->GetAllScriptPubKeyMans().size(), descriptors_before);

    // The receive descriptor of ML-DSA-44.
    auto created{wallet->SetupQuantumScriptPubKeyMan(seed_id, seed, 9, OutputType::QUANTUM, /*internal=*/false, nullptr)};
    BOOST_REQUIRE(created);
    DescriptorScriptPubKeyMan& spkm{created->get()};
    BOOST_CHECK_EQUAL(wallet->GetAllScriptPubKeyMans().size(), descriptors_before + 1);
    std::string desc_str;
    BOOST_CHECK(spkm.GetDescriptorString(desc_str, /*priv=*/false));
    BOOST_CHECK_EQUAL(desc_str, GenerateQuantumWalletDescriptor(seed_id, 9, OutputType::QUANTUM, false, nullptr).descriptor->ToString());
    BOOST_CHECK(spkm.GetDescriptorString(desc_str, /*priv=*/true));
    BOOST_CHECK(desc_str.starts_with("qsh(pk(pqhdseed(" + HexStr(seed) + ")/10002h/1h/9h/0h/0h/*h))#"));
    BOOST_CHECK(spkm.GetQuantumScheme() == 9);
    BOOST_CHECK(spkm.GetQuantumSeedIDs() == std::set<uint256>{seed_id});
    BOOST_CHECK(spkm.GetQuantumSeed(seed_id) == seed);
    BOOST_CHECK(!spkm.GetQuantumSeed(SeedID(Seed(0x31))));
    BOOST_CHECK(wallet->GetQuantumSeed(seed_id) == seed);
    BOOST_CHECK(wallet->GetQuantumSeedIDs(/*active_only=*/false) == std::set<uint256>{seed_id});
    // The key pool of the wallet is filled (-keypool=3).
    BOOST_CHECK_EQUAL(WITH_LOCK(spkm.cs_desc_man, return spkm.GetWalletDescriptor().GetEnd()), 3);
    // It is not active, and so not the one that gives addresses.
    BOOST_CHECK(wallet->GetQuantumSeedIDs(/*active_only=*/true).empty());
    BOOST_CHECK(!wallet->GetScriptPubKeyMan(OutputType::QUANTUM, /*internal=*/false));
    BOOST_CHECK(!wallet->GetActiveQuantumScheme(OutputType::QUANTUM, false));
    BOOST_CHECK(!wallet->GetNewDestination(OutputType::QUANTUM, ""));
    // The same again gives the same descriptor.
    auto again{wallet->SetupQuantumScriptPubKeyMan(seed_id, seed, 9, OutputType::QUANTUM, /*internal=*/false, nullptr)};
    BOOST_REQUIRE(again);
    BOOST_CHECK(&again->get() == &spkm);
    BOOST_CHECK_EQUAL(wallet->GetAllScriptPubKeyMans().size(), descriptors_before + 1);

    // Active: its addresses are the keys of the path, in order.
    wallet->AddActiveScriptPubKeyMan(spkm.GetID(), OutputType::QUANTUM, /*internal=*/false);
    BOOST_CHECK(wallet->GetActiveQuantumScheme(OutputType::QUANTUM, false) == 9);
    BOOST_CHECK(!wallet->GetActiveQuantumScheme(OutputType::QUANTUM, true));
    BOOST_CHECK(!wallet->GetActiveQuantumScheme(OutputType::QUANTUM_HYBRID, false));
    BOOST_CHECK(wallet->GetQuantumSeedIDs(/*active_only=*/true) == std::set<uint256>{seed_id});
    for (uint32_t index{0}; index < 2; ++index) {
        const auto dest{wallet->GetNewDestination(OutputType::QUANTUM, "")};
        BOOST_REQUIRE(dest);
        BOOST_CHECK(*dest == CTxDestination{WitnessV2ScriptHash{KeyScript(seed, 10002, 1, 9, /*change=*/0, index)}});
    }

    // The change descriptor of another scheme, and the hybrid type with the HD key of the wallet.
    auto change{wallet->SetupQuantumScriptPubKeyMan(seed_id, seed, 7, OutputType::QUANTUM, /*internal=*/true, nullptr)};
    BOOST_REQUIRE(change);
    BOOST_CHECK(&change->get() != &spkm);
    BOOST_CHECK(change->get().GetQuantumScheme() == 7);
    wallet->AddActiveScriptPubKeyMan(change->get().GetID(), OutputType::QUANTUM, /*internal=*/true);
    BOOST_CHECK(wallet->GetActiveQuantumScheme(OutputType::QUANTUM, true) == 7);
    const auto change_dest{wallet->GetNewChangeDestination(OutputType::QUANTUM)};
    BOOST_REQUIRE(change_dest);
    BOOST_CHECK(*change_dest == CTxDestination{WitnessV2ScriptHash{KeyScript(seed, 10002, 1, 7, /*change=*/1, 0)}});

    const auto hd_keys{wallet->GetHDPubKeys(CWallet::HDKeyFilter::Active)};
    BOOST_REQUIRE_EQUAL(hd_keys.size(), 1U);
    const auto hd_key{wallet->GetExtKey(hd_keys.begin()->first)};
    BOOST_REQUIRE(hd_key);
    auto hybrid{wallet->SetupQuantumScriptPubKeyMan(seed_id, seed, 10, OutputType::QUANTUM_HYBRID, /*internal=*/false, &*hd_key)};
    BOOST_REQUIRE(hybrid);
    BOOST_CHECK(hybrid->get().GetQuantumScheme() == 10);
    BOOST_CHECK(hybrid->get().GetDescriptorString(desc_str, /*priv=*/false));
    // The public form names the secp256k1 key from its last hardened step, with its origin, as for the other descriptors of the wallet.
    CExtKey account{*hd_key};
    for (const uint32_t step : {10003U, 1U, 0U}) {
        CExtKey child;
        BOOST_REQUIRE(account.Derive(child, step | 0x80000000U));
        account = child;
    }
    const std::string fingerprint{HexStr(std::span{hd_key->key.GetPubKey().GetID().begin(), 4})};
    BOOST_CHECK_EQUAL(desc_str.substr(0, desc_str.find('#')),
                      "qsh(and([" + fingerprint + "/10003h/1h/0h]" + EncodeExtPubKey(account.Neuter()) + "/0/*,pqhd(" + seed_id.ToString() + ")/10003h/1h/10h/0h/0h/*h))");
    BOOST_CHECK(hybrid->get().GetDescriptorString(desc_str, /*priv=*/true));
    BOOST_CHECK(desc_str.starts_with("qsh(and(" + EncodeExtKey(*hd_key) + "/10003h/1h/0h/0/*,pqhdseed(" + HexStr(seed) + ")/10003h/1h/10h/0h/0h/*h))#"));
    wallet->AddActiveScriptPubKeyMan(hybrid->get().GetID(), OutputType::QUANTUM_HYBRID, /*internal=*/false);
    BOOST_CHECK(wallet->GetActiveQuantumScheme(OutputType::QUANTUM_HYBRID, false) == 10);
    // The wallet still has one HD key.
    BOOST_CHECK_EQUAL(wallet->GetHDPubKeys(CWallet::HDKeyFilter::Active).size(), 1U);
    BOOST_CHECK(wallet->GetNewDestination(OutputType::QUANTUM_HYBRID, ""));
    BOOST_CHECK_EQUAL(wallet->GetAllScriptPubKeyMans().size(), descriptors_before + 3);

    // A second seed in the wallet, in a descriptor that is not active.
    const CKeyingMaterial other{Seed(0x50)};
    BOOST_REQUIRE(wallet->SetupQuantumScriptPubKeyMan(SeedID(other), other, 9, OutputType::QUANTUM, false, nullptr));
    BOOST_CHECK((wallet->GetQuantumSeedIDs(/*active_only=*/false) == std::set<uint256>{seed_id, SeedID(other)}));
    BOOST_CHECK(wallet->GetQuantumSeedIDs(/*active_only=*/true) == std::set<uint256>{seed_id});
    BOOST_CHECK(wallet->GetQuantumSeed(SeedID(other)) == other);
}

BOOST_FIXTURE_TEST_CASE(watchonly_export_needs_unlock, NewWalletSetup)
{
    const auto needs_unlock = [&] {
        LOCK(wallet->cs_wallet);
        return WatchOnlyExportNeedsUnlock(*wallet);
    };
    BOOST_REQUIRE(wallet->EncryptWallet("passphrase"));
    BOOST_REQUIRE(wallet->IsLocked());
    BOOST_CHECK(!needs_unlock());
    BOOST_REQUIRE(wallet->GetNewDestination(OutputType::BECH32, ""));
    BOOST_CHECK(!needs_unlock());
    BOOST_REQUIRE(wallet->GetNewDestination(OutputType::QUANTUM, ""));
    BOOST_CHECK(needs_unlock());
    BOOST_REQUIRE(wallet->Unlock("passphrase"));
    BOOST_CHECK(!needs_unlock());
    BOOST_REQUIRE(wallet->TopUpKeyPool());
    BOOST_REQUIRE(wallet->Lock());
    BOOST_CHECK(!needs_unlock());
    BOOST_REQUIRE(wallet->GetNewChangeDestination(OutputType::QUANTUM_HYBRID));
    BOOST_CHECK(needs_unlock());
}

BOOST_FIXTURE_TEST_CASE(locked_wallet, QuantumWalletSetup)
{
    const CKeyingMaterial seed{Seed(0x60)};
    const uint256 seed_id{SeedID(seed)};
    {
        LOCK(wallet->cs_wallet);
        BOOST_REQUIRE(wallet->SetupQuantumScriptPubKeyMan(seed_id, seed, 9, OutputType::QUANTUM, false, nullptr));
    }
    BOOST_REQUIRE(wallet->EncryptWallet("passphrase"));
    BOOST_REQUIRE(wallet->IsLocked());
    LOCK(wallet->cs_wallet);
    // The ids are known, the seed is not. Encryption gave the wallet a second seed.
    BOOST_CHECK_EQUAL(wallet->GetQuantumSeedIDs(/*active_only=*/false).size(), 2U);
    BOOST_CHECK(wallet->GetQuantumSeedIDs(/*active_only=*/false).contains(seed_id));
    BOOST_CHECK(!wallet->GetQuantumSeedIDs(/*active_only=*/true).contains(seed_id));
    BOOST_CHECK(!wallet->GetQuantumSeed(seed_id));
    // A descriptor that exists is found; a new one cannot be made.
    auto existing{wallet->SetupQuantumScriptPubKeyMan(seed_id, seed, 9, OutputType::QUANTUM, false, nullptr)};
    BOOST_REQUIRE(existing);
    BOOST_CHECK(existing->get().GetQuantumScheme() == 9);
    BOOST_CHECK(!existing->get().GetQuantumSeed(seed_id));
    const size_t count{wallet->GetAllScriptPubKeyMans().size()};
    BOOST_CHECK_EQUAL(util::ErrorString(wallet->SetupQuantumScriptPubKeyMan(seed_id, seed, 7, OutputType::QUANTUM, false, nullptr)).original,
                      "The wallet is locked: the keys of a new PQ descriptor cannot be derived");
    BOOST_CHECK_EQUAL(wallet->GetAllScriptPubKeyMans().size(), count);
    BOOST_REQUIRE(wallet->Unlock("passphrase"));
    BOOST_CHECK(wallet->GetQuantumSeed(seed_id) == seed);
    BOOST_CHECK(wallet->SetupQuantumScriptPubKeyMan(seed_id, seed, 7, OutputType::QUANTUM, false, nullptr));
    BOOST_CHECK_EQUAL(wallet->GetAllScriptPubKeyMans().size(), count + 1);
}

BOOST_FIXTURE_TEST_CASE(descriptor_of_another_scheme, QuantumWalletSetup)
{
    const CKeyingMaterial seed{Seed(0xb0)};
    const uint256 seed_id{SeedID(seed)};
    LOCK(wallet->cs_wallet);
    const auto error{[&](OutputType type, bool internal, uint8_t scheme, bool create) EXCLUSIVE_LOCKS_REQUIRED(wallet->cs_wallet) {
        const auto result{wallet->GetQuantumScriptPubKeyMan(type, internal, scheme, create)};
        return result ? std::string{"no error"} : util::ErrorString(result).original;
    }};
    // Without an active descriptor there is nothing to start from.
    BOOST_CHECK_EQUAL(error(OutputType::QUANTUM, false, 9, true), "Error: No quantum addresses available.");
    BOOST_CHECK_EQUAL(error(OutputType::QUANTUM_HYBRID, true, 9, false), "Error: No quantum-hybrid addresses available.");

    const auto hd_key{wallet->GetExtKey(*wallet->GetActiveHDPubKeysOfDefaultTypes().begin())};
    BOOST_REQUIRE(hd_key);
    const auto made{wallet->CreateQuantumScriptPubKeyMans(seed_id, seed, {{OutputType::QUANTUM, false, 9}, {OutputType::QUANTUM, true, 9}, {OutputType::QUANTUM_HYBRID, false, 9}}, &*hd_key, CWallet::QuantumActivation::IF_NONE)};
    BOOST_REQUIRE(made);
    BOOST_REQUIRE_EQUAL(made->size(), 3U);
    DescriptorScriptPubKeyMan* const receive{&made->at(0).get()};
    DescriptorScriptPubKeyMan* const change{&made->at(1).get()};
    DescriptorScriptPubKeyMan* const hybrid{&made->at(2).get()};
    BOOST_CHECK_EQUAL(error(OutputType::QUANTUM_HYBRID, true, 9, true), "Error: No quantum-hybrid addresses available.");
    const size_t count{wallet->GetAllScriptPubKeyMans().size()};

    // The scheme in use: the active descriptor.
    for (const bool create : {false, true}) {
        BOOST_CHECK(*Assert(wallet->GetQuantumScriptPubKeyMan(OutputType::QUANTUM, false, 9, create)) == receive);
        BOOST_CHECK(*Assert(wallet->GetQuantumScriptPubKeyMan(OutputType::QUANTUM, true, 9, create)) == change);
        BOOST_CHECK(*Assert(wallet->GetQuantumScriptPubKeyMan(OutputType::QUANTUM_HYBRID, false, 9, create)) == hybrid);
    }
    // Another scheme: nothing without create, and then a descriptor of its own, which is not made active.
    BOOST_CHECK(*Assert(wallet->GetQuantumScriptPubKeyMan(OutputType::QUANTUM, false, 7, /*create=*/false)) == nullptr);
    BOOST_CHECK_EQUAL(wallet->GetAllScriptPubKeyMans().size(), count);
    DescriptorScriptPubKeyMan* const falcon{*Assert(wallet->GetQuantumScriptPubKeyMan(OutputType::QUANTUM, false, 7, /*create=*/true))};
    BOOST_REQUIRE(falcon);
    BOOST_CHECK(falcon != receive);
    BOOST_CHECK_EQUAL(wallet->GetAllScriptPubKeyMans().size(), count + 1);
    BOOST_CHECK(wallet->GetScriptPubKeyMan(OutputType::QUANTUM, false) == receive);
    BOOST_CHECK(falcon->GetQuantumScheme() == 7);
    BOOST_CHECK(falcon->GetQuantumSeedIDs() == std::set<uint256>{seed_id});
    BOOST_CHECK(*Assert(falcon->GetNewDestination(OutputType::QUANTUM)) == CTxDestination{WitnessV2ScriptHash{KeyScript(seed, 10002, 1, 7, /*change=*/0, 0)}});
    BOOST_CHECK(*Assert(wallet->GetNewDestination(OutputType::QUANTUM, "")) == CTxDestination{WitnessV2ScriptHash{KeyScript(seed, 10002, 1, 9, /*change=*/0, 0)}});
    for (const bool create : {false, true}) {
        BOOST_CHECK(*Assert(wallet->GetQuantumScriptPubKeyMan(OutputType::QUANTUM, false, 7, create)) == falcon);
    }
    BOOST_CHECK_EQUAL(wallet->GetAllScriptPubKeyMans().size(), count + 1);
    // The change side has its own.
    BOOST_CHECK(*Assert(wallet->GetQuantumScriptPubKeyMan(OutputType::QUANTUM, true, 7, /*create=*/false)) == nullptr);
    DescriptorScriptPubKeyMan* const falcon_change{*Assert(wallet->GetQuantumScriptPubKeyMan(OutputType::QUANTUM, true, 7, /*create=*/true))};
    BOOST_CHECK(falcon_change != falcon);
    BOOST_CHECK(*Assert(falcon_change->GetNewDestination(OutputType::QUANTUM)) == CTxDestination{WitnessV2ScriptHash{KeyScript(seed, 10002, 1, 7, /*change=*/1, 0)}});
    // quantum-hybrid: the same HD key, the other scheme.
    DescriptorScriptPubKeyMan* const hybrid_other{*Assert(wallet->GetQuantumScriptPubKeyMan(OutputType::QUANTUM_HYBRID, false, 11, /*create=*/true))};
    std::string active_str, other_str;
    BOOST_CHECK(hybrid->GetDescriptorString(active_str, /*priv=*/false));
    BOOST_CHECK(hybrid_other->GetDescriptorString(other_str, /*priv=*/false));
    BOOST_CHECK_EQUAL(active_str.substr(0, active_str.find(",pqhd(")), other_str.substr(0, other_str.find(",pqhd(")));
    BOOST_CHECK(other_str.find(",pqhd(" + seed_id.ToString() + ")/10003h/1h/11h/0h/0h/*h))#") != std::string::npos);
    BOOST_CHECK(wallet->GetScriptPubKeyMan(OutputType::QUANTUM_HYBRID, false) == hybrid);
    BOOST_CHECK_EQUAL(wallet->GetHDPubKeys(CWallet::HDKeyFilter::All).size(), 1U);

    // When the other scheme is the one in use, the first is found from it in the same way.
    wallet->AddActiveScriptPubKeyMan(falcon->GetID(), OutputType::QUANTUM, /*internal=*/false);
    BOOST_CHECK(*Assert(wallet->GetQuantumScriptPubKeyMan(OutputType::QUANTUM, false, 9, /*create=*/false)) == receive);
    BOOST_CHECK(*Assert(wallet->GetQuantumScriptPubKeyMan(OutputType::QUANTUM, false, 7, /*create=*/false)) == falcon);
    wallet->AddActiveScriptPubKeyMan(receive->GetID(), OutputType::QUANTUM, /*internal=*/false);
}

BOOST_FIXTURE_TEST_CASE(descriptor_of_another_scheme_locked, QuantumWalletSetup)
{
    const CKeyingMaterial seed{Seed(0xb8)};
    DescriptorScriptPubKeyMan* falcon{nullptr};
    {
        LOCK(wallet->cs_wallet);
        BOOST_REQUIRE(wallet->CreateQuantumScriptPubKeyMans(SeedID(seed), seed, {{OutputType::QUANTUM, false, 9}}, nullptr, CWallet::QuantumActivation::IF_NONE));
        falcon = *Assert(wallet->GetQuantumScriptPubKeyMan(OutputType::QUANTUM, false, 7, /*create=*/true));
    }
    // A blank-free wallet gets a new seed at encryption: the descriptors of the test are made after it.
    BOOST_REQUIRE(wallet->EncryptWallet("passphrase"));
    DescriptorScriptPubKeyMan* new_falcon{nullptr};
    {
        LOCK(wallet->cs_wallet);
        BOOST_REQUIRE(wallet->IsLocked());
        DescriptorScriptPubKeyMan* const active{dynamic_cast<DescriptorScriptPubKeyMan*>(wallet->GetScriptPubKeyMan(OutputType::QUANTUM, false))};
        BOOST_REQUIRE(active);
        const std::set<uint256> new_ids{active->GetQuantumSeedIDs()};
        BOOST_REQUIRE_EQUAL(new_ids.size(), 1U);
        BOOST_CHECK(*new_ids.begin() != SeedID(seed));
        // The descriptor of the other scheme of the old seed does not belong to the active one.
        const size_t count{wallet->GetAllScriptPubKeyMans().size()};
        BOOST_CHECK(*Assert(wallet->GetQuantumScriptPubKeyMan(OutputType::QUANTUM, false, 7, /*create=*/false)) == nullptr);
        const auto locked{wallet->GetQuantumScriptPubKeyMan(OutputType::QUANTUM, false, 7, /*create=*/true)};
        BOOST_REQUIRE(!locked);
        BOOST_CHECK_EQUAL(util::ErrorString(locked).original, "The wallet is locked: the keys of a new PQ descriptor cannot be derived");
        BOOST_CHECK_EQUAL(wallet->GetAllScriptPubKeyMans().size(), count);
        BOOST_REQUIRE(wallet->Unlock("passphrase"));
        new_falcon = *Assert(wallet->GetQuantumScriptPubKeyMan(OutputType::QUANTUM, false, 7, /*create=*/true));
        BOOST_REQUIRE(new_falcon);
        BOOST_CHECK(new_falcon != falcon);
        BOOST_CHECK(new_falcon->GetQuantumSeedIDs() == new_ids);
    }
    // Lock() takes the mutex of the relock before the mutex of the wallet.
    BOOST_REQUIRE(wallet->Lock());
    LOCK(wallet->cs_wallet);
    // Locked, a descriptor that exists is found, with or without create, and gives the addresses it has keys for.
    for (const bool create : {false, true}) {
        BOOST_CHECK(*Assert(wallet->GetQuantumScriptPubKeyMan(OutputType::QUANTUM, false, 7, create)) == new_falcon);
    }
    BOOST_CHECK(new_falcon->GetNewDestination(OutputType::QUANTUM));
}

BOOST_FIXTURE_TEST_CASE(descriptor_of_another_scheme_needs_a_wallet_made_one, QuantumWalletSetup)
{
    const std::string seed{HexStr(Seed(0xc0))};
    const std::string xpub{EncodeExtPubKey(MasterKey().Neuter())};
    struct Case {
        std::string desc;
        OutputType type;
        bool internal;
        uint8_t scheme; //!< its own
    };
    const std::vector<Case> cases{
        // Another account
        {"qsh(pk(pqhdseed(" + seed + ")/10002h/1h/9h/5h/0h/*h))", OutputType::QUANTUM, false, 9},
        // The change path, in use for receiving
        {"qsh(pk(pqhdseed(" + seed + ")/10002h/1h/8h/0h/1h/*h))", OutputType::QUANTUM, false, 8},
        // The path of the hybrid type
        {"qsh(pk(pqhdseed(" + seed + ")/10003h/1h/9h/0h/1h/*h))", OutputType::QUANTUM, true, 9},
        // Two keys
        {"qsh(multi(1,pqhdseed(" + seed + ")/10002h/1h/9h/0h/0h/*h,pqhdseed(" + seed + ")/10002h/1h/9h/1h/0h/*h))", OutputType::QUANTUM, false, 9},
        // A key that is written out
        {"qsh(pk(" + HexStr(PublicKey(Seed(0xc1), 10002, 1, 7, 0, 0)) + "))", OutputType::QUANTUM, true, 7},
        // quantum-hybrid with a secp256k1 key on another path
        {"qsh(and(" + xpub + "/0/*,pqhdseed(" + seed + ")/10003h/1h/9h/0h/0h/*h))", OutputType::QUANTUM_HYBRID, false, 9},
    };
    for (const Case& test : cases) {
        DescriptorScriptPubKeyMan* const spkm{CreateDescriptor(*wallet, test.desc, /*success=*/true)};
        BOOST_REQUIRE(spkm);
        LOCK(wallet->cs_wallet);
        wallet->AddActiveScriptPubKeyMan(spkm->GetID(), test.type, test.internal);
        const size_t count{wallet->GetAllScriptPubKeyMans().size()};
        // Its own scheme is given from it.
        BOOST_CHECK_MESSAGE(*Assert(wallet->GetQuantumScriptPubKeyMan(test.type, test.internal, test.scheme, /*create=*/true)) == spkm, test.desc);
        for (const bool create : {false, true}) {
            const auto other{wallet->GetQuantumScriptPubKeyMan(test.type, test.internal, 10, create)};
            BOOST_REQUIRE_MESSAGE(!other, test.desc);
            BOOST_CHECK_EQUAL(util::ErrorString(other).original,
                              strprintf("The active %s descriptor of the address type %s is not one that the wallet made, so a descriptor of another scheme cannot be derived from it",
                                        test.internal ? "change" : "receive", FormatOutputType(test.type)));
        }
        BOOST_CHECK_EQUAL(wallet->GetAllScriptPubKeyMans().size(), count);
    }
}

BOOST_FIXTURE_TEST_CASE(no_address_before_activation, MainNetQuantumWalletSetup)
{
    const std::string refusal{"Error: Post-quantum addresses are not given before the deployment quantum_bells is active on the block chain. Until then anyone could spend the coins sent to them"};
    const CKeyingMaterial seed{Seed(0xd0)};
    LOCK(wallet->cs_wallet);
    BOOST_CHECK(!wallet->IsQuantumActive());
    // The descriptors can be made, and they are in use.
    const auto hd_key{wallet->GetExtKey(*wallet->GetActiveHDPubKeysOfDefaultTypes().begin())};
    BOOST_REQUIRE(hd_key);
    const auto made{wallet->CreateQuantumScriptPubKeyMans(SeedID(seed), seed, {{OutputType::QUANTUM, false, 9}, {OutputType::QUANTUM, true, 9}, {OutputType::QUANTUM_HYBRID, false, 9}, {OutputType::QUANTUM_HYBRID, true, 9}}, &*hd_key, CWallet::QuantumActivation::IF_NONE)};
    BOOST_REQUIRE(made);
    BOOST_REQUIRE_EQUAL(made->size(), 4U);
    BOOST_CHECK(wallet->CanGetAddresses());
    // No address of either type, for receiving or for change, also not from a descriptor directly.
    for (const OutputType type : QUANTUM_OUTPUT_TYPES) {
        const auto receive{wallet->GetNewDestination(type, "")};
        BOOST_REQUIRE(!receive);
        BOOST_CHECK_EQUAL(util::ErrorString(receive).original, refusal);
        const auto change{wallet->GetNewChangeDestination(type)};
        BOOST_REQUIRE(!change);
        BOOST_CHECK_EQUAL(util::ErrorString(change).original, refusal);
    }
    DescriptorScriptPubKeyMan* const falcon{*Assert(wallet->GetQuantumScriptPubKeyMan(OutputType::QUANTUM, false, 7, /*create=*/true))};
    const auto direct{falcon->GetNewDestination(OutputType::QUANTUM)};
    BOOST_REQUIRE(!direct);
    BOOST_CHECK_EQUAL(util::ErrorString(direct).original, refusal);
    // No key was used up by the attempts.
    for (const auto& spkm : *made) BOOST_CHECK_EQUAL(WITH_LOCK(spkm.get().cs_desc_man, return spkm.get().GetWalletDescriptor().GetNext()), 0);
    BOOST_CHECK_EQUAL(WITH_LOCK(falcon->cs_desc_man, return falcon->GetWalletDescriptor().GetNext()), 0);
    // The other address types are as before.
    for (const OutputType type : OUTPUT_TYPES) {
        BOOST_CHECK(wallet->GetNewDestination(type, ""));
        BOOST_CHECK(wallet->GetNewChangeDestination(type));
    }
}

BOOST_FIXTURE_TEST_CASE(address_after_activation, QuantumWalletSetup)
{
    // Regtest: in force from the first block.
    const CKeyingMaterial seed{Seed(0xd8)};
    LOCK(wallet->cs_wallet);
    BOOST_CHECK(wallet->IsQuantumActive());
    BOOST_REQUIRE(wallet->CreateQuantumScriptPubKeyMans(SeedID(seed), seed, {{OutputType::QUANTUM, false, 9}, {OutputType::QUANTUM, true, 9}}, nullptr, CWallet::QuantumActivation::IF_NONE));
    BOOST_CHECK(wallet->GetNewDestination(OutputType::QUANTUM, ""));
    BOOST_CHECK(wallet->GetNewChangeDestination(OutputType::QUANTUM));
    // A wallet that is not connected to a chain cannot know.
    CWallet offline{/*chain=*/nullptr, "", CreateMockableWalletDatabase()};
    BOOST_CHECK(!offline.IsQuantumActive());
}

BOOST_FIXTURE_TEST_CASE(scheme_of_a_descriptor, QuantumWalletSetup)
{
    const std::string seed{HexStr(Seed(0x40))};
    const std::string xpub{EncodeExtPubKey(MasterKey().Neuter())};
    const auto key{[&](int scheme) { return strprintf("pqhdseed(%s)/10002h/1h/%dh/0h/0h/*h", seed, scheme); }};
    const std::vector<std::pair<std::string, std::optional<uint8_t>>> cases{
        {"qsh(pk(" + key(8) + "))", 8},
        {"qsh(multi(1," + key(11) + "," + key(11) + "))", 11},
        // The secp256k1 key does not count.
        {"qsh(and(" + xpub + "/0/*," + key(7) + "))", 7},
        {"qsh(multi(2," + key(10) + "," + xpub + "/0/*," + xpub + "/1/*))", 10},
        // Keys of two schemes, and no PQ key.
        {"qsh(multi(1," + key(9) + "," + key(7) + "))", std::nullopt},
        {"qsh(and(" + key(9) + "," + xpub + "/0/*," + key(10) + "))", std::nullopt},
        {"qsh(pk(" + xpub + "/0/*))", std::nullopt},
        {"wpkh(" + xpub + "/5/*)", std::nullopt},
    };
    for (const auto& [desc_str, scheme] : cases) {
        const DescriptorScriptPubKeyMan* spkm{CreateDescriptor(*wallet, desc_str, /*success=*/true)};
        BOOST_REQUIRE(spkm);
        BOOST_CHECK_MESSAGE(spkm->GetQuantumScheme() == scheme, desc_str);
        BOOST_CHECK_MESSAGE(spkm->GetQuantumSeedIDs().empty() == (desc_str.find("pqhdseed") == std::string::npos), desc_str);
    }
}

BOOST_FIXTURE_TEST_CASE(encryption_renews_the_seed, QuantumWalletSetup)
{
    const CKeyingMaterial seed{Seed(0x80)};
    const uint256 seed_id{SeedID(seed)};
    const auto same{[](const std::vector<CWallet::QuantumDescriptorKind>& types, const std::vector<std::tuple<OutputType, bool, uint8_t>>& expected) {
        std::vector<std::tuple<OutputType, bool, uint8_t>> have;
        have.reserve(types.size());
        for (const auto& t : types) have.emplace_back(t.type, t.internal, t.scheme);
        return have == expected;
    }};
    const std::vector<std::tuple<OutputType, bool, uint8_t>> expected{
        {OutputType::QUANTUM, false, 9},
        {OutputType::QUANTUM, true, 7},
        {OutputType::QUANTUM_HYBRID, false, 10},
    };
    CExtPubKey old_xpub;
    CTxDestination old_dest;
    size_t count_before{0};
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK(wallet->GetActiveQuantumTypes().empty());
        const std::set<CExtPubKey> xpubs{wallet->GetActiveHDPubKeysOfDefaultTypes()};
        BOOST_REQUIRE_EQUAL(xpubs.size(), 1U);
        old_xpub = *xpubs.begin();
        const auto hd_key{wallet->GetExtKey(old_xpub)};
        BOOST_REQUIRE(hd_key);
        for (const auto& [type, internal, scheme] : expected) {
            auto spkm{wallet->SetupQuantumScriptPubKeyMan(seed_id, seed, scheme, type, internal, &*hd_key)};
            BOOST_REQUIRE(spkm);
            wallet->AddActiveScriptPubKeyMan(spkm->get().GetID(), type, internal);
        }
        // Not active: it is not renewed.
        BOOST_REQUIRE(wallet->SetupQuantumScriptPubKeyMan(seed_id, seed, 8, OutputType::QUANTUM, false, nullptr));
        BOOST_CHECK(same(wallet->GetActiveQuantumTypes(), expected));
        old_dest = *Assert(wallet->GetNewDestination(OutputType::QUANTUM, ""));
        BOOST_CHECK_EQUAL(wallet->GetHDPubKeys(CWallet::HDKeyFilter::Active).size(), 1U);
        count_before = wallet->GetAllScriptPubKeyMans().size();
    }

    BOOST_REQUIRE(wallet->EncryptWallet("passphrase"));
    BOOST_REQUIRE(wallet->IsLocked());
    LOCK(wallet->cs_wallet);
    // The ids of the seeds are known when locked: one new seed, for all four sides.
    const std::set<uint256> active_ids{wallet->GetQuantumSeedIDs(/*active_only=*/true)};
    BOOST_REQUIRE_EQUAL(active_ids.size(), 1U);
    const uint256 new_id{*active_ids.begin()};
    BOOST_CHECK(new_id != seed_id);
    BOOST_CHECK((wallet->GetQuantumSeedIDs(/*active_only=*/false) == std::set<uint256>{seed_id, new_id}));
    // The same address types, sides and schemes; the side that had no descriptor has one now, of
    // the scheme that the wallet takes when none is chosen. The descriptors of before are kept.
    auto expected_after{expected};
    expected_after.emplace_back(OutputType::QUANTUM_HYBRID, true, DEFAULT_QUANTUM_SCHEME);
    BOOST_CHECK(same(wallet->GetActiveQuantumTypes(), expected_after));
    BOOST_CHECK_EQUAL(wallet->GetAllScriptPubKeyMans().size(), count_before + 2 * OUTPUT_TYPES.size() + 4);
    BOOST_CHECK(wallet->IsMine(GetScriptForDestination(old_dest)));
    // Locked, it gives the addresses of the new seed that it has keys for.
    const auto dest{wallet->GetNewDestination(OutputType::QUANTUM, "")};
    BOOST_REQUIRE(dest);
    const auto change_dest{wallet->GetNewChangeDestination(OutputType::QUANTUM)};
    BOOST_REQUIRE(change_dest);
    BOOST_CHECK(!wallet->GetQuantumSeed(new_id));
    BOOST_CHECK(!wallet->GetQuantumSeed(seed_id));

    BOOST_REQUIRE(wallet->Unlock("passphrase"));
    const auto new_seed{wallet->GetQuantumSeed(new_id)};
    BOOST_REQUIRE(new_seed);
    BOOST_CHECK(SeedID(*new_seed) == new_id);
    BOOST_CHECK(*new_seed != seed);
    BOOST_CHECK(wallet->GetQuantumSeed(seed_id) == seed);
    BOOST_CHECK(*dest == CTxDestination{WitnessV2ScriptHash{KeyScript(*new_seed, 10002, 1, 9, /*change=*/0, 0)}});
    BOOST_CHECK(*change_dest == CTxDestination{WitnessV2ScriptHash{KeyScript(*new_seed, 10002, 1, 7, /*change=*/1, 0)}});
    // quantum-hybrid has the new HD key of the wallet, so the wallet still has one active HD key.
    const std::set<CExtPubKey> xpubs{wallet->GetActiveHDPubKeysOfDefaultTypes()};
    BOOST_REQUIRE_EQUAL(xpubs.size(), 1U);
    BOOST_CHECK(*xpubs.begin() != old_xpub);
    BOOST_CHECK_EQUAL(wallet->GetHDPubKeys(CWallet::HDKeyFilter::Active).size(), 1U);
    BOOST_CHECK_EQUAL(wallet->GetHDPubKeys(CWallet::HDKeyFilter::All).size(), 2U);
    const auto* hybrid{dynamic_cast<DescriptorScriptPubKeyMan*>(wallet->GetScriptPubKeyMan(OutputType::QUANTUM_HYBRID, /*internal=*/false))};
    BOOST_REQUIRE(hybrid);
    std::string desc_str;
    BOOST_CHECK(hybrid->GetDescriptorString(desc_str, /*priv=*/true));
    BOOST_CHECK(desc_str.starts_with("qsh(and(" + EncodeExtKey(*Assert(wallet->GetExtKey(*xpubs.begin()))) + "/10003h/1h/0h/0/*,pqhdseed(" + HexStr(*new_seed) + ")/10003h/1h/10h/0h/0h/*h))#"));
    const auto* hybrid_change{dynamic_cast<DescriptorScriptPubKeyMan*>(wallet->GetScriptPubKeyMan(OutputType::QUANTUM_HYBRID, /*internal=*/true))};
    BOOST_REQUIRE(hybrid_change);
    BOOST_CHECK(hybrid_change->GetQuantumSeedIDs() == std::set<uint256>{new_id});
    BOOST_CHECK(hybrid_change->GetDescriptorString(desc_str, /*priv=*/true));
    BOOST_CHECK(desc_str.starts_with("qsh(and(" + EncodeExtKey(*Assert(wallet->GetExtKey(*xpubs.begin()))) + "/10003h/1h/0h/1/*,pqhdseed(" + HexStr(*new_seed) + ")/10003h/1h/9h/0h/1h/*h))#"));
}

BOOST_FIXTURE_TEST_CASE(encryption_keeps_descriptors_taken_into_use, QuantumWalletSetup)
{
    const std::string seed{HexStr(Seed(0x90))};
    // An active PQ descriptor that is not of one scheme stays in use for its address type and side.
    const DescriptorScriptPubKeyMan* two_schemes{CreateDescriptor(*wallet, strprintf("qsh(multi(1,pqhdseed(%s)/10002h/1h/9h/0h/0h/*h,pqhdseed(%s)/10002h/1h/7h/0h/0h/*h))", seed, seed), /*success=*/true)};
    BOOST_REQUIRE(two_schemes);
    // The same for one that the wallet has no seed of: a key that is written out.
    const DescriptorScriptPubKeyMan* watched{CreateDescriptor(*wallet, "qsh(pk(" + HexStr(PublicKey(Seed(0x91), 10002, 1, 9, 1, 0)) + "))", /*success=*/true)};
    BOOST_REQUIRE(watched);
    BOOST_CHECK(watched->GetQuantumScheme() == 9);
    {
        LOCK(wallet->cs_wallet);
        wallet->AddActiveScriptPubKeyMan(two_schemes->GetID(), OutputType::QUANTUM, /*internal=*/false);
        wallet->AddActiveScriptPubKeyMan(watched->GetID(), OutputType::QUANTUM, /*internal=*/true);
        BOOST_CHECK(wallet->GetActiveQuantumTypes().empty());
    }
    const size_t count_before{WITH_LOCK(wallet->cs_wallet, return wallet->GetAllScriptPubKeyMans().size())};
    BOOST_REQUIRE(wallet->EncryptWallet("passphrase"));
    LOCK(wallet->cs_wallet);
    // The other address type had no descriptor: it gets its two, of a new seed.
    BOOST_CHECK_EQUAL(wallet->GetAllScriptPubKeyMans().size(), count_before + 2 * OUTPUT_TYPES.size() + 2);
    BOOST_CHECK(wallet->GetScriptPubKeyMan(OutputType::QUANTUM, /*internal=*/false) == two_schemes);
    BOOST_CHECK(wallet->GetScriptPubKeyMan(OutputType::QUANTUM, /*internal=*/true) == watched);
    const std::set<uint256> ids{wallet->GetQuantumSeedIDs(/*active_only=*/false)};
    BOOST_CHECK_EQUAL(ids.size(), 2U);
    BOOST_CHECK(ids.contains(SeedID(Seed(0x90))));
    const auto types{wallet->GetActiveQuantumTypes()};
    BOOST_REQUIRE_EQUAL(types.size(), 2U);
    for (const auto& kind : types) {
        BOOST_CHECK(kind.type == OutputType::QUANTUM_HYBRID);
        BOOST_CHECK_EQUAL(kind.scheme, DEFAULT_QUANTUM_SCHEME);
        const auto* spkm{dynamic_cast<const DescriptorScriptPubKeyMan*>(wallet->GetScriptPubKeyMan(kind.type, kind.internal))};
        BOOST_REQUIRE(spkm);
        BOOST_CHECK(!spkm->GetQuantumSeedIDs().contains(SeedID(Seed(0x90))));
    }
}

BOOST_FIXTURE_TEST_CASE(encryption_of_a_blank_wallet, QuantumWalletSetup)
{
    // A blank wallet gets no new keys when it is encrypted: not of the usual address types, and not PQ keys.
    TestUnloadWallet(std::move(wallet));
    wallet = TestCreateWallet(CreateMockableWalletDatabase(), context, WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_BLANK_WALLET);
    const CKeyingMaterial seed{Seed(0xa0)};
    const DescriptorScriptPubKeyMan* receive{nullptr};
    {
        LOCK(wallet->cs_wallet);
        const auto created{wallet->CreateQuantumScriptPubKeyMans(SeedID(seed), seed, {{OutputType::QUANTUM, false, 9}, {OutputType::QUANTUM, true, 9}}, nullptr, CWallet::QuantumActivation::IF_NONE)};
        BOOST_REQUIRE(created);
        BOOST_REQUIRE_EQUAL(created->size(), 2U);
        receive = &created->at(0).get();
        BOOST_CHECK(wallet->IsWalletFlagSet(WALLET_FLAG_BLANK_WALLET));
        BOOST_CHECK_EQUAL(wallet->GetActiveQuantumTypes().size(), 2U);
    }
    BOOST_REQUIRE(wallet->EncryptWallet("passphrase"));
    LOCK(wallet->cs_wallet);
    BOOST_CHECK_EQUAL(wallet->GetAllScriptPubKeyMans().size(), 2U);
    BOOST_CHECK(wallet->GetScriptPubKeyMan(OutputType::QUANTUM, /*internal=*/false) == receive);
    BOOST_CHECK(wallet->GetQuantumSeedIDs(/*active_only=*/false) == std::set<uint256>{SeedID(seed)});
    BOOST_REQUIRE(wallet->Unlock("passphrase"));
    BOOST_CHECK(wallet->GetQuantumSeed(SeedID(seed)) == seed);
}

BOOST_FIXTURE_TEST_CASE(wallet_without_private_keys, QuantumWalletSetup)
{
    TestUnloadWallet(std::move(wallet));
    wallet = TestCreateWallet(CreateMockableWalletDatabase(), context, WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_DISABLE_PRIVATE_KEYS);
    const CKeyingMaterial seed{Seed(0x70)};
    LOCK(wallet->cs_wallet);
    BOOST_CHECK_EQUAL(util::ErrorString(wallet->SetupQuantumScriptPubKeyMan(SeedID(seed), seed, 9, OutputType::QUANTUM, false, nullptr)).original,
                      "This wallet cannot hold the seed of PQ keys");
    BOOST_CHECK(wallet->GetAllScriptPubKeyMans().empty());
}

BOOST_FIXTURE_TEST_CASE(wallet_with_external_signer, QuantumWalletSetup)
{
    // The keys of such a wallet are in a device, which has no PQ keys.
    const CKeyingMaterial seed{Seed(0x78)};
    LOCK(wallet->cs_wallet);
    const size_t count{wallet->GetAllScriptPubKeyMans().size()};
    wallet->SetWalletFlag(WALLET_FLAG_EXTERNAL_SIGNER);
    BOOST_CHECK_EQUAL(util::ErrorString(wallet->SetupQuantumScriptPubKeyMan(SeedID(seed), seed, 9, OutputType::QUANTUM, false, nullptr)).original,
                      "This wallet cannot hold the seed of PQ keys");
    BOOST_CHECK_EQUAL(wallet->GetAllScriptPubKeyMans().size(), count);
}

// Bells: a new wallet has a seed of PQ keys and the descriptors of both PQ address types.
static void CheckNewWallet(CWallet& wallet, uint32_t coin) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    const std::string c{util::ToString(coin)};
    BOOST_CHECK_EQUAL(wallet.GetAllScriptPubKeyMans().size(), 2 * OUTPUT_TYPES.size() + 4);
    BOOST_CHECK_EQUAL(wallet.GetActiveScriptPubKeyMans().size(), 2 * OUTPUT_TYPES.size() + 4);
    // One seed, which the wallet gives out
    const std::set<uint256> ids{wallet.GetQuantumSeedIDs(/*active_only=*/false)};
    BOOST_REQUIRE_EQUAL(ids.size(), 1U);
    BOOST_CHECK(wallet.GetQuantumSeedIDs(/*active_only=*/true) == ids);
    const std::string id{ids.begin()->ToString()};
    const auto seed{wallet.GetQuantumSeed(*ids.begin())};
    BOOST_REQUIRE(seed);
    BOOST_CHECK(SeedID(*seed) == *ids.begin());
    // The HD key of the usual descriptors is the one of the quantum-hybrid descriptors
    const std::set<CExtPubKey> xpubs{wallet.GetActiveHDPubKeysOfDefaultTypes()};
    BOOST_REQUIRE_EQUAL(xpubs.size(), 1U);
    BOOST_CHECK_EQUAL(wallet.GetHDPubKeys(CWallet::HDKeyFilter::Active).size(), 1U);
    const std::string XPRV{EncodeExtKey(*Assert(wallet.GetExtKey(*xpubs.begin())))};
    const std::string SEED{HexStr(*seed)};

    // The descriptors as the wallet writes them out with their secrets
    const std::map<std::pair<OutputType, bool>, std::string> expected{
        {{OutputType::QUANTUM, false}, "qsh(pk(pqhdseed(" + SEED + ")/10002h/" + c + "h/9h/0h/0h/*h))"},
        {{OutputType::QUANTUM, true}, "qsh(pk(pqhdseed(" + SEED + ")/10002h/" + c + "h/9h/0h/1h/*h))"},
        {{OutputType::QUANTUM_HYBRID, false}, "qsh(and(" + XPRV + "/10003h/" + c + "h/0h/0/*,pqhdseed(" + SEED + ")/10003h/" + c + "h/9h/0h/0h/*h))"},
        {{OutputType::QUANTUM_HYBRID, true}, "qsh(and(" + XPRV + "/10003h/" + c + "h/0h/1/*,pqhdseed(" + SEED + ")/10003h/" + c + "h/9h/0h/1h/*h))"},
    };
    std::set<uint256> managers;
    for (const auto& [side, desc] : expected) {
        const auto* spkm{dynamic_cast<DescriptorScriptPubKeyMan*>(wallet.GetScriptPubKeyMan(side.first, side.second))};
        BOOST_REQUIRE(spkm);
        managers.insert(spkm->GetID());
        std::string desc_str;
        BOOST_CHECK(spkm->GetDescriptorString(desc_str, /*priv=*/true));
        BOOST_CHECK_EQUAL(desc_str, desc + "#" + GetDescriptorChecksum(desc));
        // Without the secrets it names the seed by its id
        BOOST_CHECK(spkm->GetDescriptorString(desc_str, /*priv=*/false));
        BOOST_CHECK(desc_str.find("pqhd(" + id + ")/") != std::string::npos);
        BOOST_CHECK(desc_str.find(SEED) == std::string::npos);
        BOOST_CHECK(desc_str.find(XPRV) == std::string::npos);
        BOOST_CHECK(wallet.GetActiveQuantumScheme(side.first, side.second) == std::optional<uint8_t>{DEFAULT_QUANTUM_SCHEME});
        BOOST_CHECK(spkm->HavePrivateKeys());
        // The key pool is filled as that of any other descriptor
        BOOST_CHECK_EQUAL(spkm->GetKeyPoolSize(), 3U);
        BOOST_CHECK_EQUAL(spkm->GetScriptPubKeys().size(), 3U);
    }
    BOOST_CHECK_EQUAL(managers.size(), 4U);
    BOOST_CHECK_EQUAL(wallet.GetActiveQuantumTypes().size(), 4U);
    // The address type that the wallet gives when none is asked for stays the usual one
    BOOST_CHECK(wallet.m_default_address_type == OutputType::BECH32);
    BOOST_CHECK(std::holds_alternative<WitnessV0KeyHash>(*Assert(wallet.GetNewDestination(wallet.m_default_address_type, ""))));
    // The change of a payment is of a usual type, as before: bech32m when nothing else decides it.
    BOOST_CHECK(wallet.TransactionChangeType(std::nullopt, {}) == OutputType::BECH32M);
    BOOST_CHECK(wallet.TransactionChangeType(std::nullopt, {CRecipient{WitnessV2ScriptHash{uint256::ONE}, 1, false}}) == OutputType::BECH32M);
    BOOST_CHECK(wallet.TransactionChangeType(std::nullopt, {CRecipient{WitnessV0KeyHash{}, 1, false}}) == OutputType::BECH32);
}

BOOST_FIXTURE_TEST_CASE(new_wallet, NewWalletSetup)
{
    LOCK(wallet->cs_wallet);
    CheckNewWallet(*wallet, 1);
    BOOST_CHECK_EQUAL(DEFAULT_QUANTUM_SCHEME, 9); // ML-DSA-44: the paths above have it
    // On regtest the output type is in force: the wallet gives the addresses at once.
    const CKeyingMaterial seed{*Assert(wallet->GetQuantumSeed(*wallet->GetQuantumSeedIDs(/*active_only=*/true).begin()))};
    BOOST_CHECK(*Assert(wallet->GetNewDestination(OutputType::QUANTUM, "")) == CTxDestination{WitnessV2ScriptHash{KeyScript(seed, 10002, 1, 9, /*change=*/0, 0)}});
    BOOST_CHECK(*Assert(wallet->GetNewDestination(OutputType::QUANTUM, "")) == CTxDestination{WitnessV2ScriptHash{KeyScript(seed, 10002, 1, 9, /*change=*/0, 1)}});
    BOOST_CHECK(*Assert(wallet->GetNewChangeDestination(OutputType::QUANTUM)) == CTxDestination{WitnessV2ScriptHash{KeyScript(seed, 10002, 1, 9, /*change=*/1, 0)}});
    const auto hybrid{wallet->GetNewDestination(OutputType::QUANTUM_HYBRID, "")};
    BOOST_REQUIRE(hybrid);
    BOOST_CHECK(std::holds_alternative<WitnessV2ScriptHash>(*hybrid));
    BOOST_CHECK(wallet->IsMine(*hybrid));
    // Another scheme comes from the same seed.
    BOOST_CHECK(*Assert(wallet->GetNewDestination(OutputType::QUANTUM, "", 7)) == CTxDestination{WitnessV2ScriptHash{KeyScript(seed, 10002, 1, 7, /*change=*/0, 0)}});
    BOOST_CHECK_EQUAL(wallet->GetQuantumSeedIDs(/*active_only=*/false).size(), 1U);
}

BOOST_FIXTURE_TEST_CASE(new_wallet_main, MainNetNewWalletSetup)
{
    LOCK(wallet->cs_wallet);
    CheckNewWallet(*wallet, 762);
    // The keys are there for the first backup, the addresses are not given yet.
    for (const OutputType type : QUANTUM_OUTPUT_TYPES) {
        BOOST_CHECK(!wallet->GetNewDestination(type, ""));
        BOOST_CHECK(!wallet->GetNewChangeDestination(type));
    }
}

BOOST_FIXTURE_TEST_CASE(new_wallets_differ, NewWalletSetup)
{
    // Each wallet has a seed of its own.
    auto other{TestCreateWallet(CreateMockableWalletDatabase(), context, WALLET_FLAG_DESCRIPTORS)};
    const uint256 id{WITH_LOCK(wallet->cs_wallet, return uint256{*wallet->GetQuantumSeedIDs(/*active_only=*/true).begin()})};
    const uint256 other_id{WITH_LOCK(other->cs_wallet, return uint256{*other->GetQuantumSeedIDs(/*active_only=*/true).begin()})};
    BOOST_CHECK(id != other_id);
    TestUnloadWallet(std::move(other));
}

BOOST_FIXTURE_TEST_CASE(new_wallet_without_keys, NewWalletSetup)
{
    // No keys of any kind for a blank wallet and for one that has no private keys.
    for (const uint64_t flags : {WALLET_FLAG_BLANK_WALLET, WALLET_FLAG_DISABLE_PRIVATE_KEYS}) {
        auto other{TestCreateWallet(CreateMockableWalletDatabase(), context, WALLET_FLAG_DESCRIPTORS | flags)};
        {
            LOCK(other->cs_wallet);
            BOOST_CHECK(other->GetAllScriptPubKeyMans().empty());
            BOOST_CHECK(other->GetQuantumSeedIDs(/*active_only=*/false).empty());
        }
        TestUnloadWallet(std::move(other));
    }
}

BOOST_FIXTURE_TEST_CASE(new_wallet_is_reloaded, NewWalletSetup)
{
    // What was made at creation is what the wallet has after it was closed and opened.
    std::map<std::pair<OutputType, bool>, uint256> ids;
    uint256 seed_id;
    CKeyingMaterial seed;
    {
        LOCK(wallet->cs_wallet);
        seed_id = *wallet->GetQuantumSeedIDs(/*active_only=*/true).begin();
        seed = *Assert(wallet->GetQuantumSeed(seed_id));
        for (const auto& kind : wallet->GetActiveQuantumTypes()) ids[{kind.type, kind.internal}] = Assert(wallet->GetScriptPubKeyMan(kind.type, kind.internal))->GetID();
    }
    BOOST_REQUIRE_EQUAL(ids.size(), 4U);
    auto database{CreateMockableWalletDatabase()};
    {
        // The records of the wallet, copied to a second database
        MockableSQLiteBatch to{static_cast<MockableSQLiteDatabase&>(*database)};
        const auto from{wallet->GetDatabase().MakeBatch()};
        const auto cursor{from->GetNewCursor()};
        size_t records{0};
        while (true) {
            DataStream key, value;
            if (cursor->Next(key, value) != DatabaseCursor::Status::MORE) break;
            BOOST_REQUIRE(to.WriteKey(std::move(key), std::move(value)));
            ++records;
        }
        BOOST_REQUIRE_GT(records, 30U);
    }
    TestUnloadWallet(std::move(wallet));
    wallet = TestLoadWallet(std::move(database), context);
    LOCK(wallet->cs_wallet);
    CheckNewWallet(*wallet, 1);
    BOOST_CHECK(wallet->GetQuantumSeed(seed_id) == seed);
    for (const auto& [side, id] : ids) BOOST_CHECK(Assert(wallet->GetScriptPubKeyMan(side.first, side.second))->GetID() == id);
}

BOOST_FIXTURE_TEST_CASE(encryption_of_a_new_wallet, NewWalletSetup)
{
    // Encryption gives new keys of every kind: the seed of PQ keys was stored unencrypted, too.
    uint256 old_id;
    CTxDestination old_dest;
    {
        LOCK(wallet->cs_wallet);
        old_id = *wallet->GetQuantumSeedIDs(/*active_only=*/true).begin();
        old_dest = *Assert(wallet->GetNewDestination(OutputType::QUANTUM, ""));
        // The wallet was switched to another scheme for one address type and side.
        const auto falcon{wallet->GetQuantumScriptPubKeyMan(OutputType::QUANTUM, /*internal=*/false, 7, /*create=*/true)};
        BOOST_REQUIRE(falcon);
        wallet->AddActiveScriptPubKeyMan((*falcon)->GetID(), OutputType::QUANTUM, /*internal=*/false);
        BOOST_CHECK(wallet->GetActiveQuantumScheme(OutputType::QUANTUM, false) == std::optional<uint8_t>{7});
    }
    BOOST_REQUIRE(wallet->EncryptWallet("passphrase"));
    LOCK(wallet->cs_wallet);
    const std::set<uint256> active{wallet->GetQuantumSeedIDs(/*active_only=*/true)};
    BOOST_REQUIRE_EQUAL(active.size(), 1U);
    BOOST_CHECK(*active.begin() != old_id);
    BOOST_CHECK((wallet->GetQuantumSeedIDs(/*active_only=*/false) == std::set<uint256>{old_id, *active.begin()}));
    // 12 of creation, the one of the other scheme, and 12 new ones
    BOOST_CHECK_EQUAL(wallet->GetAllScriptPubKeyMans().size(), 2 * (2 * OUTPUT_TYPES.size() + 4) + 1);
    BOOST_CHECK_EQUAL(wallet->GetActiveQuantumTypes().size(), 4U);
    BOOST_CHECK(wallet->GetActiveQuantumScheme(OutputType::QUANTUM, false) == std::optional<uint8_t>{7});
    BOOST_CHECK(wallet->GetActiveQuantumScheme(OutputType::QUANTUM, true) == std::optional<uint8_t>{9});
    BOOST_CHECK(wallet->GetActiveQuantumScheme(OutputType::QUANTUM_HYBRID, false) == std::optional<uint8_t>{9});
    BOOST_CHECK(wallet->GetActiveQuantumScheme(OutputType::QUANTUM_HYBRID, true) == std::optional<uint8_t>{9});
    BOOST_CHECK(wallet->IsMine(old_dest));
    BOOST_CHECK(!wallet->GetQuantumSeed(*active.begin()));
    BOOST_REQUIRE(wallet->Unlock("passphrase"));
    const auto seed{wallet->GetQuantumSeed(*active.begin())};
    BOOST_REQUIRE(seed);
    BOOST_CHECK(*Assert(wallet->GetNewDestination(OutputType::QUANTUM, "")) == CTxDestination{WitnessV2ScriptHash{KeyScript(*seed, 10002, 1, 7, /*change=*/0, 0)}});
    BOOST_CHECK(wallet->GetQuantumSeed(old_id).has_value());
}

BOOST_FIXTURE_TEST_CASE(encryption_gives_quantum_keys, QuantumWalletSetup)
{
    // A wallet without PQ keys gets them with the other new keys when it is encrypted.
    BOOST_REQUIRE(wallet->EncryptWallet("passphrase"));
    LOCK(wallet->cs_wallet);
    BOOST_CHECK_EQUAL(wallet->GetAllScriptPubKeyMans().size(), 2 * OUTPUT_TYPES.size() + 2 * OUTPUT_TYPES.size() + 4);
    BOOST_CHECK_EQUAL(wallet->GetQuantumSeedIDs(/*active_only=*/true).size(), 1U);
    BOOST_CHECK_EQUAL(wallet->GetActiveQuantumTypes().size(), 4U);
    for (const auto& kind : wallet->GetActiveQuantumTypes()) BOOST_CHECK_EQUAL(kind.scheme, DEFAULT_QUANTUM_SCHEME);
    // The seed is stored encrypted
    BOOST_CHECK(!wallet->GetQuantumSeed(*wallet->GetQuantumSeedIDs(/*active_only=*/true).begin()));
    BOOST_REQUIRE(wallet->Unlock("passphrase"));
    BOOST_CHECK(wallet->GetQuantumSeed(*wallet->GetQuantumSeedIDs(/*active_only=*/true).begin()).has_value());
}

//! Whether AddMissingQuantumKeys does nothing for this wallet and says nothing.
static bool LeftAlone(CWallet& wallet) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    const auto before{wallet.GetAllScriptPubKeyMans()};
    const auto active_before{wallet.GetActiveScriptPubKeyMans()};
    const auto notice{wallet.AddMissingQuantumKeys()};
    return !notice && wallet.GetAllScriptPubKeyMans() == before && wallet.GetActiveScriptPubKeyMans() == active_before;
}

BOOST_FIXTURE_TEST_CASE(existing_wallet_gets_quantum_keys, QuantumWalletSetup)
{
    // A wallet from before PQ keys, as 3.x made it, gets what a new wallet has. Once.
    LOCK(wallet->cs_wallet);
    BOOST_CHECK(wallet->LacksQuantumKeys());
    const auto usual{wallet->GetActiveScriptPubKeyMans()};
    const auto notice{wallet->AddMissingQuantumKeys()};
    BOOST_REQUIRE(notice);
    const std::string start{"Post-quantum keys were added to the wallet \"default wallet\". Make a new backup of it: earlier backups do not contain these keys. "
                            "Bells Core 3.x cannot open the wallet any more; a copy of the wallet file as it was before is at \""};
    BOOST_REQUIRE(notice->original.starts_with(start));
    // The copy is in the wallet directory, named after the wallet and the time
    const fs::path copy{fs::PathFromString(notice->original.substr(start.size(), notice->original.size() - start.size() - 2))};
    BOOST_CHECK(notice->original.ends_with(".pre-quantum.bak\"."));
    BOOST_CHECK(copy.parent_path() == GetWalletDir());
    BOOST_CHECK(fs::PathToString(copy.filename()).starts_with("default_wallet_"));
    BOOST_CHECK(!wallet->LacksQuantumKeys());
    CheckNewWallet(*wallet, 1);
    // The descriptors that it had are in use as before
    for (auto* spkm : usual) BOOST_CHECK(wallet->GetActiveScriptPubKeyMans().contains(spkm));
    BOOST_CHECK(LeftAlone(*wallet));
    BOOST_CHECK(wallet->GetNewDestination(OutputType::QUANTUM, ""));
    BOOST_CHECK(wallet->GetNewDestination(OutputType::QUANTUM_HYBRID, ""));
    BOOST_CHECK(wallet->GetNewChangeDestination(OutputType::QUANTUM));
}

BOOST_FIXTURE_TEST_CASE(existing_wallet_gets_quantum_keys_main, MainNetQuantumWalletSetup)
{
    // On the main network: the keys of its coin type, also while the deployment is not active.
    LOCK(wallet->cs_wallet);
    BOOST_REQUIRE(wallet->AddMissingQuantumKeys());
    CheckNewWallet(*wallet, 762);
    BOOST_CHECK(!wallet->GetNewDestination(OutputType::QUANTUM, ""));
}

BOOST_FIXTURE_TEST_CASE(existing_wallet_left_alone, QuantumWalletSetup)
{
    const auto recreate{[&](uint64_t flags) {
        TestUnloadWallet(std::move(wallet));
        wallet = flags ? TestCreateWallet(CreateMockableWalletDatabase(), context, flags) : TestCreateWalletWithoutQuantumKeys(CreateMockableWalletDatabase(), context);
    }};
    {
        // The option is off
        LOCK(wallet->cs_wallet);
        wallet->m_quantum_keys = false;
        BOOST_CHECK(wallet->LacksQuantumKeys());
        BOOST_CHECK(LeftAlone(*wallet));
        wallet->m_quantum_keys = true;
    }
    {
        // A wallet that has a seed of PQ keys, with no descriptor of it in use
        const CKeyingMaterial seed{Seed(0xb0)};
        LOCK(wallet->cs_wallet);
        BOOST_REQUIRE(wallet->CreateQuantumScriptPubKeyMans(SeedID(seed), seed, {{OutputType::QUANTUM, false, 9}}, nullptr, CWallet::QuantumActivation::NO));
        BOOST_CHECK(wallet->GetActiveQuantumTypes().empty());
        BOOST_CHECK(!wallet->LacksQuantumKeys());
        BOOST_CHECK(LeftAlone(*wallet));
    }
    recreate(0);
    {
        // A wallet without a seed that has a PQ descriptor in use: one key, written out
        const DescriptorScriptPubKeyMan* watched{CreateDescriptor(*wallet, "qsh(pk(" + HexStr(PublicKey(Seed(0xb1), 10002, 1, 9, 1, 0)) + "))", /*success=*/true)};
        BOOST_REQUIRE(watched);
        LOCK(wallet->cs_wallet);
        BOOST_CHECK(wallet->LacksQuantumKeys()); // not in use
        wallet->AddActiveScriptPubKeyMan(watched->GetID(), OutputType::QUANTUM_HYBRID, /*internal=*/true);
        BOOST_CHECK(!wallet->LacksQuantumKeys());
        BOOST_CHECK(LeftAlone(*wallet));
    }
    recreate(0);
    {
        // Two HD keys in use: the wallet does not choose between them
        const CExtKey other{[] { CExtKey key; key.SetSeed(MakeByteSpan(Seed(0xb2))); return key; }()};
        const DescriptorScriptPubKeyMan* second{CreateDescriptor(*wallet, "wpkh(" + EncodeExtKey(other) + "/84h/1h/0h/0/*)", /*success=*/true)};
        BOOST_REQUIRE(second);
        LOCK(wallet->cs_wallet);
        wallet->AddActiveScriptPubKeyMan(second->GetID(), OutputType::BECH32, /*internal=*/false);
        BOOST_CHECK_EQUAL(wallet->GetActiveHDPubKeysOfDefaultTypes().size(), 2U);
        BOOST_CHECK(wallet->LacksQuantumKeys());
        BOOST_CHECK(LeftAlone(*wallet));
    }
    for (const uint64_t flags : {WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_BLANK_WALLET, WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_DISABLE_PRIVATE_KEYS}) {
        recreate(flags);
        LOCK(wallet->cs_wallet);
        BOOST_CHECK(!wallet->LacksQuantumKeys());
        BOOST_CHECK(LeftAlone(*wallet));
    }
    recreate(0);
    {
        // The keys of such a wallet are in a device
        LOCK(wallet->cs_wallet);
        wallet->SetWalletFlag(WALLET_FLAG_EXTERNAL_SIGNER);
        BOOST_CHECK(!wallet->LacksQuantumKeys());
        BOOST_CHECK(LeftAlone(*wallet));
    }
    recreate(WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_BLANK_WALLET);
    {
        // No HD key at all: a wallet of imported keys that is not blank any more
        LOCK(wallet->cs_wallet);
        wallet->UnsetWalletFlag(WALLET_FLAG_BLANK_WALLET);
        BOOST_CHECK(wallet->LacksQuantumKeys());
        BOOST_CHECK(LeftAlone(*wallet));
    }
}

BOOST_FIXTURE_TEST_CASE(encrypted_existing_wallet_gets_quantum_keys_when_unlocked, QuantumWalletSetup)
{
    // An encrypted wallet from before PQ keys (made here with the option off).
    wallet->m_quantum_keys = false;
    BOOST_REQUIRE(wallet->EncryptWallet("passphrase"));
    wallet->m_quantum_keys = true;
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK_EQUAL(wallet->GetAllScriptPubKeyMans().size(), 4 * OUTPUT_TYPES.size());
        BOOST_CHECK(wallet->LacksQuantumKeys());
        // Locked, it cannot get them
        BOOST_CHECK(wallet->IsLocked());
        BOOST_CHECK(LeftAlone(*wallet));
    }
    std::vector<bilingual_str> warnings;
    BOOST_CHECK(!wallet->Unlock("another passphrase", &warnings));
    BOOST_CHECK(warnings.empty());
    BOOST_CHECK(WITH_LOCK(wallet->cs_wallet, return wallet->LacksQuantumKeys()));
    // The first unlock gives them, and says so
    BOOST_REQUIRE(wallet->Unlock("passphrase", &warnings));
    BOOST_REQUIRE_EQUAL(warnings.size(), 1U);
    BOOST_CHECK(warnings[0].original.starts_with("Post-quantum keys were added to the wallet \"default wallet\". Make a new backup of it"));
    uint256 seed_id;
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK_EQUAL(wallet->GetAllScriptPubKeyMans().size(), 4 * OUTPUT_TYPES.size() + 4);
        BOOST_CHECK_EQUAL(wallet->GetActiveQuantumTypes().size(), 4U);
        const std::set<uint256> ids{wallet->GetQuantumSeedIDs(/*active_only=*/true)};
        BOOST_REQUIRE_EQUAL(ids.size(), 1U);
        seed_id = *ids.begin();
        BOOST_CHECK(wallet->GetQuantumSeed(seed_id).has_value());
        // The secp256k1 keys of quantum-hybrid come from the HD key in use, the one made at encryption
        const std::set<CExtPubKey> xpubs{wallet->GetActiveHDPubKeysOfDefaultTypes()};
        BOOST_REQUIRE_EQUAL(xpubs.size(), 1U);
        std::string desc;
        BOOST_REQUIRE(dynamic_cast<DescriptorScriptPubKeyMan*>(wallet->GetScriptPubKeyMan(OutputType::QUANTUM_HYBRID, false))->GetDescriptorString(desc, /*priv=*/true));
        BOOST_CHECK(desc.starts_with("qsh(and(" + EncodeExtKey(*Assert(wallet->GetExtKey(*xpubs.begin()))) + "/10003h/1h/0h/0/*,"));
    }
    // The seed is stored encrypted, and the wallet gives the addresses of the keys it made
    wallet->Lock();
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK(!wallet->GetQuantumSeed(seed_id));
        BOOST_CHECK(wallet->GetNewDestination(OutputType::QUANTUM, ""));
        BOOST_CHECK(wallet->GetNewDestination(OutputType::QUANTUM_HYBRID, ""));
    }
    // Once
    warnings.clear();
    BOOST_REQUIRE(wallet->Unlock("passphrase", &warnings));
    BOOST_CHECK(warnings.empty());
    BOOST_CHECK_EQUAL(WITH_LOCK(wallet->cs_wallet, return wallet->GetAllScriptPubKeyMans().size()), 4 * OUTPUT_TYPES.size() + 4);
}

BOOST_FIXTURE_TEST_CASE(unlock_without_a_list_for_warnings, QuantumWalletSetup)
{
    wallet->m_quantum_keys = false;
    BOOST_REQUIRE(wallet->EncryptWallet("passphrase"));
    wallet->m_quantum_keys = true;
    BOOST_REQUIRE(wallet->Unlock("passphrase"));
    BOOST_CHECK_EQUAL(WITH_LOCK(wallet->cs_wallet, return wallet->GetActiveQuantumTypes().size()), 4U);
}

BOOST_FIXTURE_TEST_CASE(wallets_with_the_option_off, NewWalletSetup)
{
    // -walletquantumkeys=0: a new wallet is as 3.x made it, and stays so when it is encrypted.
    m_args.ForceSetArg("-walletquantumkeys", "0");
    auto other{TestCreateWallet(CreateMockableWalletDatabase(), context, WALLET_FLAG_DESCRIPTORS)};
    {
        LOCK(other->cs_wallet);
        BOOST_CHECK(!other->m_quantum_keys);
        BOOST_CHECK_EQUAL(other->GetAllScriptPubKeyMans().size(), 2 * OUTPUT_TYPES.size());
        BOOST_CHECK(other->LacksQuantumKeys());
        BOOST_CHECK(LeftAlone(*other));
    }
    BOOST_REQUIRE(other->EncryptWallet("passphrase"));
    BOOST_REQUIRE(other->Unlock("passphrase"));
    {
        LOCK(other->cs_wallet);
        BOOST_CHECK_EQUAL(other->GetAllScriptPubKeyMans().size(), 4 * OUTPUT_TYPES.size());
        BOOST_CHECK(other->LacksQuantumKeys());
    }
    TestUnloadWallet(std::move(other));
    // A wallet that has PQ keys gets new ones at encryption all the same: the old seed was stored unencrypted.
    wallet->m_quantum_keys = false;
    const uint256 old_id{WITH_LOCK(wallet->cs_wallet, return uint256{*wallet->GetQuantumSeedIDs(/*active_only=*/true).begin()})};
    BOOST_REQUIRE(wallet->EncryptWallet("passphrase"));
    LOCK(wallet->cs_wallet);
    BOOST_CHECK_EQUAL(wallet->GetActiveQuantumTypes().size(), 4U);
    const std::set<uint256> active{wallet->GetQuantumSeedIDs(/*active_only=*/true)};
    BOOST_REQUIRE_EQUAL(active.size(), 1U);
    BOOST_CHECK(*active.begin() != old_id);
}

//! What a wallet reports through its ShowProgress, and what any wallet reports through the node.
struct ProgressLog {
    using Reports = std::vector<std::pair<std::string, int>>;
    Reports wallet_reports;
    Reports node_reports;
    std::optional<btcsignals::scoped_connection> wallet_connection;
    btcsignals::scoped_connection node_connection;
    explicit ProgressLog(CWallet* wallet = nullptr)
        : node_connection{::uiInterface.ShowProgress.connect([this](const std::string& title, int percent, bool resume_possible) {
              BOOST_CHECK(!resume_possible);
              node_reports.emplace_back(title, percent);
          })}
    {
        if (wallet) wallet_connection.emplace(wallet->ShowProgress.connect([this](const std::string& title, int percent) { wallet_reports.emplace_back(title, percent); }));
    }
    static std::vector<int> Percents(const Reports& reports)
    {
        std::vector<int> percents;
        for (const auto& [_, percent] : reports) percents.push_back(percent);
        return percents;
    }
    //! One report from start to end: 0, rising numbers from 1 to 99, 100; all with the title.
    static bool IsOneRun(const Reports& reports, const std::string& title, size_t size)
    {
        if (reports.size() != size || size < 2) return false;
        for (size_t i{0}; i < size; ++i) {
            if (reports[i].first != title) return false;
            const int percent{reports[i].second};
            if (i == 0 ? percent != 0 : i == size - 1 ? percent != 100 : (percent < 1 || percent > 99 || percent <= reports[i - 1].second)) return false;
        }
        return true;
    }
};

BOOST_FIXTURE_TEST_CASE(progress_of_new_descriptors, NewWalletSetup)
{
    // Keys of another scheme take seconds to make: the wallet reports each key of the key pool (3 here).
    const std::string title{"[default wallet] Generating post-quantum keys…"};
    ProgressLog log{wallet.get()};
    LOCK(wallet->cs_wallet);
    // Nothing to make, nothing to report
    BOOST_REQUIRE(wallet->GetQuantumScriptPubKeyMan(OutputType::QUANTUM, false, 9, /*create=*/true));
    BOOST_REQUIRE(wallet->GetQuantumScriptPubKeyMan(OutputType::QUANTUM, false, 7, /*create=*/false));
    BOOST_CHECK(log.wallet_reports.empty());
    // One descriptor
    BOOST_REQUIRE(wallet->GetQuantumScriptPubKeyMan(OutputType::QUANTUM, false, 7, /*create=*/true));
    BOOST_CHECK((ProgressLog::Percents(log.wallet_reports) == std::vector<int>{0, 33, 66, 99, 100}));
    BOOST_CHECK(ProgressLog::IsOneRun(log.wallet_reports, title, 5));
    log.wallet_reports.clear();
    BOOST_REQUIRE(wallet->GetQuantumScriptPubKeyMan(OutputType::QUANTUM, false, 7, /*create=*/true));
    BOOST_CHECK(log.wallet_reports.empty());
    // Three at once, one of which exists: the steps are the keys of the two new ones
    const uint256 seed_id{*wallet->GetQuantumSeedIDs(/*active_only=*/true).begin()};
    const CKeyingMaterial seed{*Assert(wallet->GetQuantumSeed(seed_id))};
    const auto made{wallet->CreateQuantumScriptPubKeyMans(seed_id, seed, {{OutputType::QUANTUM, false, 7}, {OutputType::QUANTUM, true, 7}, {OutputType::QUANTUM, false, 10}}, nullptr, CWallet::QuantumActivation::NO)};
    BOOST_REQUIRE(made);
    BOOST_CHECK_EQUAL(made->size(), 2U);
    BOOST_CHECK((ProgressLog::Percents(log.wallet_reports) == std::vector<int>{0, 16, 33, 50, 66, 83, 99, 100}));
    // Refused before anything is made: no report. All of this went through the wallet, not the node.
    log.wallet_reports.clear();
    BOOST_CHECK(!wallet->CreateQuantumScriptPubKeyMans(seed_id, seed, {{OutputType::QUANTUM_HYBRID, false, 7}}, nullptr, CWallet::QuantumActivation::NO));
    BOOST_CHECK(log.wallet_reports.empty());
    BOOST_CHECK(log.node_reports.empty());
}

BOOST_FIXTURE_TEST_CASE(progress_of_wallet_creation, NewWalletSetup)
{
    // A wallet that is being created reports through the node: a GUI does not know the wallet yet.
    const std::string title{"[default wallet] Creating wallet…"};
    const auto create{[&](uint64_t flags, ProgressLog& log) {
        auto created{TestCreateWallet(CreateMockableWalletDatabase(), context, flags)};
        TestUnloadWallet(std::move(created));
        BOOST_CHECK(log.wallet_reports.empty());
    }};
    {
        // 12 descriptors of 3 keys: 36 steps, each a number of its own
        ProgressLog log;
        create(WALLET_FLAG_DESCRIPTORS, log);
        BOOST_CHECK_MESSAGE(ProgressLog::IsOneRun(log.node_reports, title, 38), log.node_reports.size());
    }
    {
        // Wallets that make no keys report nothing
        ProgressLog log;
        create(WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_BLANK_WALLET, log);
        create(WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_DISABLE_PRIVATE_KEYS, log);
        BOOST_CHECK(log.node_reports.empty());
    }
    {
        // Without PQ keys: 8 descriptors of 3 keys
        m_args.ForceSetArg("-walletquantumkeys", "0");
        ProgressLog log;
        create(WALLET_FLAG_DESCRIPTORS, log);
        BOOST_CHECK_MESSAGE(ProgressLog::IsOneRun(log.node_reports, title, 26), log.node_reports.size());
        m_args.ForceSetArg("-walletquantumkeys", "1");
    }
    {
        // More keys than numbers: each number once
        m_args.ForceSetArg("-keypool", "40");
        ProgressLog log;
        create(WALLET_FLAG_DESCRIPTORS, log);
        BOOST_CHECK_MESSAGE(ProgressLog::IsOneRun(log.node_reports, title, 101), log.node_reports.size());
        m_args.ForceSetArg("-keypool", "3");
    }
    {
        // A wallet that is created with a passphrase makes its keys when it is encrypted
        ProgressLog log;
        DatabaseOptions options;
        options.require_create = true;
        options.create_flags = WALLET_FLAG_DESCRIPTORS;
        options.create_passphrase = "passphrase";
        DatabaseStatus status;
        bilingual_str error;
        std::vector<bilingual_str> warnings;
        auto born{CreateWallet(context, "born", /*load_on_start=*/std::nullopt, options, status, error, warnings)};
        BOOST_REQUIRE_MESSAGE(born, error.original);
        BOOST_CHECK_MESSAGE(ProgressLog::IsOneRun(log.node_reports, "[born] Creating wallet…", 38), log.node_reports.size());
        BOOST_CHECK_EQUAL(WITH_LOCK(born->cs_wallet, return born->GetActiveQuantumTypes().size()), 4U);
        BOOST_CHECK(RemoveWallet(context, born, /*load_on_start=*/std::nullopt));
        TestUnloadWallet(std::move(born));
    }
    {
        // Encryption of a wallet that exists, new keys for a wallet from before PQ keys: no report
        ProgressLog log{wallet.get()};
        BOOST_REQUIRE(wallet->EncryptWallet("passphrase"));
        auto old{TestCreateWalletWithoutQuantumKeys(CreateMockableWalletDatabase(), context)};
        log.node_reports.clear();
        BOOST_REQUIRE(WITH_LOCK(old->cs_wallet, return old->AddMissingQuantumKeys()));
        TestUnloadWallet(std::move(old));
        BOOST_CHECK(log.node_reports.empty());
        BOOST_CHECK(log.wallet_reports.empty());
    }
}

BOOST_FIXTURE_TEST_CASE(quantum_descriptor_missing, NewWalletSetup)
{
    // What a GUI asks before it makes the keys of a scheme away from its own thread.
    {
        LOCK(wallet->cs_wallet);
        // The schemes of the wallet exist; the others would have to be made.
        BOOST_CHECK(!wallet->QuantumDescriptorMissing(OutputType::QUANTUM, pq::kSchemePrefixMLDSA44));
        BOOST_CHECK(!wallet->QuantumDescriptorMissing(OutputType::QUANTUM_HYBRID, pq::kSchemePrefixMLDSA44));
        for (const uint8_t prefix : {pq::kSchemePrefixFalcon512, pq::kSchemePrefixFalcon1024, pq::kSchemePrefixMLDSA65, pq::kSchemePrefixMLDSA87}) {
            BOOST_CHECK(wallet->QuantumDescriptorMissing(OutputType::QUANTUM, prefix));
        }
        BOOST_CHECK(wallet->QuantumDescriptorMissing(OutputType::QUANTUM_HYBRID, pq::kSchemePrefixMLDSA65));
        // Asking makes nothing
        const size_t count{wallet->GetAllScriptPubKeyMans().size()};
        BOOST_CHECK(wallet->QuantumDescriptorMissing(OutputType::QUANTUM, pq::kSchemePrefixFalcon512));
        BOOST_CHECK_EQUAL(wallet->GetAllScriptPubKeyMans().size(), count);
        // Made: not missing any more, for that address type only
        BOOST_REQUIRE(wallet->GetQuantumScriptPubKeyMan(OutputType::QUANTUM, false, pq::kSchemePrefixFalcon512, /*create=*/true));
        BOOST_CHECK(!wallet->QuantumDescriptorMissing(OutputType::QUANTUM, pq::kSchemePrefixFalcon512));
        BOOST_CHECK(wallet->QuantumDescriptorMissing(OutputType::QUANTUM_HYBRID, pq::kSchemePrefixFalcon512));
        // Nothing to make for what the wallet refuses: other address types, schemes that do not exist
        BOOST_CHECK(!wallet->QuantumDescriptorMissing(OutputType::BECH32, pq::kSchemePrefixFalcon1024));
        BOOST_CHECK(!wallet->QuantumDescriptorMissing(OutputType::BECH32M, pq::kSchemePrefixFalcon1024));
        BOOST_CHECK(!wallet->QuantumDescriptorMissing(OutputType::QUANTUM, 6));
        BOOST_CHECK(!wallet->QuantumDescriptorMissing(OutputType::QUANTUM, 12));
    }
    // A wallet without a seed has nothing to make them from. The lock of the first wallet is
    // released before: unloading a wallet waits for the notifications of the node, and a
    // notification for the first wallet waits for that lock.
    auto blank{TestCreateWallet(CreateMockableWalletDatabase(), context, WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_BLANK_WALLET)};
    BOOST_CHECK(!WITH_LOCK(blank->cs_wallet, return blank->QuantumDescriptorMissing(OutputType::QUANTUM, pq::kSchemePrefixFalcon512)));
    TestUnloadWallet(std::move(blank));
}

BOOST_FIXTURE_TEST_CASE(quantum_descriptor_missing_main, MainNetNewWalletSetup)
{
    // No address before the rules are in force, so no keys to make for one.
    LOCK(wallet->cs_wallet);
    BOOST_REQUIRE(!wallet->IsQuantumActive());
    BOOST_CHECK(!wallet->QuantumDescriptorMissing(OutputType::QUANTUM, pq::kSchemePrefixFalcon512));
    BOOST_CHECK(!wallet->QuantumDescriptorMissing(OutputType::QUANTUM, pq::kSchemePrefixMLDSA44));
}

BOOST_FIXTURE_TEST_CASE(creation_key_steps, NewWalletSetup)
{
    // The number of keys that a new wallet makes, which the progress is measured against: 3 for each descriptor here.
    const auto steps{[&](uint64_t flags, bool quantum_keys) {
        auto blank{TestCreateWallet(CreateMockableWalletDatabase(), context, WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_BLANK_WALLET)};
        uint64_t count;
        {
            LOCK(blank->cs_wallet);
            blank->m_quantum_keys = quantum_keys;
            if (!(flags & WALLET_FLAG_BLANK_WALLET)) blank->UnsetWalletFlag(WALLET_FLAG_BLANK_WALLET);
            for (const uint64_t flag : {uint64_t{WALLET_FLAG_DISABLE_PRIVATE_KEYS}, uint64_t{WALLET_FLAG_EXTERNAL_SIGNER}}) {
                if (flags & flag) blank->SetWalletFlag(flag);
            }
            count = blank->CreationKeySteps();
        }
        TestUnloadWallet(std::move(blank));
        return count;
    }};
    BOOST_CHECK_EQUAL(steps(0, true), 36U);
    BOOST_CHECK_EQUAL(steps(0, false), 24U);
    BOOST_CHECK_EQUAL(steps(WALLET_FLAG_BLANK_WALLET, true), 0U);
    BOOST_CHECK_EQUAL(steps(WALLET_FLAG_DISABLE_PRIVATE_KEYS, true), 0U);
    // A wallet of an external signer has no private keys and no post-quantum keys, and fills key pools
    BOOST_CHECK_EQUAL(steps(WALLET_FLAG_DISABLE_PRIVATE_KEYS | WALLET_FLAG_EXTERNAL_SIGNER, true), 24U);
    BOOST_CHECK_EQUAL(steps(WALLET_FLAG_DISABLE_PRIVATE_KEYS | WALLET_FLAG_EXTERNAL_SIGNER, false), 24U);
    // A key pool of no keys still gets one key for each descriptor
    wallet->m_keypool_size = 0;
    BOOST_CHECK_EQUAL(WITH_LOCK(wallet->cs_wallet, return wallet->CreationKeySteps()), 12U);
}

BOOST_FIXTURE_TEST_CASE(set_active_quantum_scheme, NewWalletSetup)
{
    // What the options dialog of the GUI does: the scheme of one address type, both sides, as setquantumscheme.
    ProgressLog log{wallet.get()};
    LOCK(wallet->cs_wallet);
    const auto active{[&](OutputType type) EXCLUSIVE_LOCKS_REQUIRED(wallet->cs_wallet) {
        return std::pair{wallet->GetScriptPubKeyMan(type, /*internal=*/false), wallet->GetScriptPubKeyMan(type, /*internal=*/true)};
    }};
    const auto schemes{[&](OutputType type) EXCLUSIVE_LOCKS_REQUIRED(wallet->cs_wallet) {
        return std::pair{wallet->GetActiveQuantumScheme(type, /*internal=*/false), wallet->GetActiveQuantumScheme(type, /*internal=*/true)};
    }};
    const auto both{[](uint8_t prefix) { return std::pair{std::optional<uint8_t>{prefix}, std::optional<uint8_t>{prefix}}; }};
    const auto first{active(OutputType::QUANTUM)};
    const auto hybrid_first{active(OutputType::QUANTUM_HYBRID)};
    const size_t count{wallet->GetAllScriptPubKeyMans().size()};
    const CTxDestination old_address{*Assert(wallet->GetNewDestination(OutputType::QUANTUM, ""))};

    // The scheme in use: nothing to do
    BOOST_CHECK(!wallet->QuantumSchemeNeedsKeys(OutputType::QUANTUM, pq::kSchemePrefixMLDSA44));
    const auto same{wallet->SetActiveQuantumScheme(OutputType::QUANTUM, pq::kSchemePrefixMLDSA44)};
    BOOST_REQUIRE(same);
    BOOST_CHECK(!*same);
    BOOST_CHECK(active(OutputType::QUANTUM) == first);
    BOOST_CHECK(log.wallet_reports.empty());

    // Another scheme: two descriptors are made, with one report of progress for both, and they give the addresses
    BOOST_CHECK(wallet->QuantumSchemeNeedsKeys(OutputType::QUANTUM, pq::kSchemePrefixFalcon512));
    BOOST_CHECK_EQUAL(wallet->GetAllScriptPubKeyMans().size(), count);
    const auto changed{wallet->SetActiveQuantumScheme(OutputType::QUANTUM, pq::kSchemePrefixFalcon512)};
    BOOST_REQUIRE(changed);
    BOOST_CHECK(*changed);
    BOOST_CHECK(schemes(OutputType::QUANTUM) == both(pq::kSchemePrefixFalcon512));
    BOOST_CHECK_EQUAL(wallet->GetAllScriptPubKeyMans().size(), count + 2);
    BOOST_CHECK((ProgressLog::Percents(log.wallet_reports) == std::vector<int>{0, 16, 33, 50, 66, 83, 99, 100}));
    BOOST_CHECK(ProgressLog::IsOneRun(log.wallet_reports, "[default wallet] Generating post-quantum keys…", 8));
    BOOST_CHECK(!wallet->QuantumSchemeNeedsKeys(OutputType::QUANTUM, pq::kSchemePrefixFalcon512));
    // The other address type is as it was
    BOOST_CHECK(active(OutputType::QUANTUM_HYBRID) == hybrid_first);
    BOOST_CHECK(schemes(OutputType::QUANTUM_HYBRID) == both(pq::kSchemePrefixMLDSA44));
    // New addresses are of the new scheme; an address from before is still the wallet's, with its scheme
    const CTxDestination new_address{*Assert(wallet->GetNewDestination(OutputType::QUANTUM, ""))};
    BOOST_CHECK(wallet->GetQuantumSchemeOf(new_address) == std::optional<uint8_t>{pq::kSchemePrefixFalcon512});
    BOOST_CHECK(wallet->GetQuantumSchemeOf(old_address) == std::optional<uint8_t>{pq::kSchemePrefixMLDSA44});
    BOOST_CHECK(wallet->IsMine(old_address));
    // The scheme of an address: of post-quantum addresses of this wallet only
    BOOST_CHECK(wallet->GetQuantumSchemeOf(*Assert(wallet->GetNewDestination(OutputType::QUANTUM_HYBRID, ""))) == std::optional<uint8_t>{pq::kSchemePrefixMLDSA44});
    BOOST_CHECK(!wallet->GetQuantumSchemeOf(*Assert(wallet->GetNewDestination(OutputType::BECH32, ""))));
    BOOST_CHECK(!wallet->GetQuantumSchemeOf(*Assert(wallet->GetNewDestination(OutputType::BECH32M, ""))));
    BOOST_CHECK(!wallet->GetQuantumSchemeOf(WitnessV2ScriptHash{uint256::ONE}));
    BOOST_CHECK(!wallet->GetQuantumSchemeOf(CNoDestination{}));

    // Back: the descriptors from before give the addresses again, nothing is made
    log.wallet_reports.clear();
    BOOST_CHECK(!wallet->QuantumSchemeNeedsKeys(OutputType::QUANTUM, pq::kSchemePrefixMLDSA44));
    const auto back{wallet->SetActiveQuantumScheme(OutputType::QUANTUM, pq::kSchemePrefixMLDSA44)};
    BOOST_REQUIRE(back);
    BOOST_CHECK(*back);
    BOOST_CHECK(active(OutputType::QUANTUM) == first);
    BOOST_CHECK_EQUAL(wallet->GetAllScriptPubKeyMans().size(), count + 2);
    BOOST_CHECK(log.wallet_reports.empty());

    // A scheme that has one of its two descriptors: the progress counts the keys of the other one only
    BOOST_REQUIRE(wallet->GetQuantumScriptPubKeyMan(OutputType::QUANTUM, /*internal=*/false, pq::kSchemePrefixFalcon1024, /*create=*/true));
    log.wallet_reports.clear();
    BOOST_CHECK(wallet->QuantumSchemeNeedsKeys(OutputType::QUANTUM, pq::kSchemePrefixFalcon1024));
    BOOST_REQUIRE(wallet->SetActiveQuantumScheme(OutputType::QUANTUM, pq::kSchemePrefixFalcon1024));
    BOOST_CHECK(schemes(OutputType::QUANTUM) == both(pq::kSchemePrefixFalcon1024));
    BOOST_CHECK((ProgressLog::Percents(log.wallet_reports) == std::vector<int>{0, 33, 66, 99, 100}));
    BOOST_REQUIRE(wallet->SetActiveQuantumScheme(OutputType::QUANTUM, pq::kSchemePrefixMLDSA44));
    log.wallet_reports.clear();

    // The hybrid type has its own scheme
    BOOST_REQUIRE(wallet->SetActiveQuantumScheme(OutputType::QUANTUM_HYBRID, pq::kSchemePrefixMLDSA87));
    BOOST_CHECK(schemes(OutputType::QUANTUM_HYBRID) == both(pq::kSchemePrefixMLDSA87));
    BOOST_CHECK(schemes(OutputType::QUANTUM) == both(pq::kSchemePrefixMLDSA44));

    // Only the sides that give addresses are set: here the wallet gives no change addresses of the type
    wallet->DeactivateScriptPubKeyMan(first.second->GetID(), OutputType::QUANTUM, /*internal=*/true);
    log.wallet_reports.clear();
    BOOST_CHECK(wallet->QuantumSchemeNeedsKeys(OutputType::QUANTUM, pq::kSchemePrefixMLDSA65));
    BOOST_REQUIRE(wallet->SetActiveQuantumScheme(OutputType::QUANTUM, pq::kSchemePrefixMLDSA65));
    BOOST_CHECK(wallet->GetActiveQuantumScheme(OutputType::QUANTUM, false) == std::optional<uint8_t>{pq::kSchemePrefixMLDSA65});
    BOOST_CHECK(!wallet->GetScriptPubKeyMan(OutputType::QUANTUM, /*internal=*/true));
    BOOST_CHECK((ProgressLog::Percents(log.wallet_reports) == std::vector<int>{0, 33, 66, 99, 100}));

    // Refused, and nothing is asked of a wallet for what it would refuse
    const size_t count_now{wallet->GetAllScriptPubKeyMans().size()};
    for (const auto& [type, prefix, text] : {std::tuple{OutputType::BECH32, uint8_t{pq::kSchemePrefixFalcon512}, "A signature scheme is chosen for the post-quantum address types only"},
                                             std::tuple{OutputType::QUANTUM, uint8_t{12}, "The signature scheme is not known"},
                                             std::tuple{OutputType::QUANTUM, uint8_t{6}, "The signature scheme is not known"}}) {
        const auto refused{wallet->SetActiveQuantumScheme(type, prefix)};
        BOOST_CHECK(!refused);
        BOOST_CHECK_EQUAL(util::ErrorString(refused).original, text);
        BOOST_CHECK(!wallet->QuantumSchemeNeedsKeys(type, prefix));
    }
    BOOST_CHECK_EQUAL(wallet->GetAllScriptPubKeyMans().size(), count_now);
    // A wallet that gives no addresses of the type
    wallet->DeactivateScriptPubKeyMan(wallet->GetScriptPubKeyMan(OutputType::QUANTUM, false)->GetID(), OutputType::QUANTUM, /*internal=*/false);
    const auto none{wallet->SetActiveQuantumScheme(OutputType::QUANTUM, pq::kSchemePrefixFalcon512)};
    BOOST_CHECK(!none);
    BOOST_CHECK_EQUAL(util::ErrorString(none).original, "Error: No quantum addresses available.");
    BOOST_CHECK(!wallet->QuantumSchemeNeedsKeys(OutputType::QUANTUM, pq::kSchemePrefixFalcon512));
}

BOOST_FIXTURE_TEST_CASE(set_active_quantum_scheme_locked, NewWalletSetup)
{
    // A locked wallet cannot make keys. When one of the two descriptors cannot be had, nothing is switched.
    BOOST_REQUIRE(wallet->EncryptWallet("passphrase"));
    BOOST_REQUIRE(wallet->Unlock("passphrase"));
    {
        LOCK(wallet->cs_wallet);
        // The receiving descriptor of Falcon-512 exists, the one for change does not
        BOOST_REQUIRE(wallet->GetQuantumScriptPubKeyMan(OutputType::QUANTUM, /*internal=*/false, pq::kSchemePrefixFalcon512, /*create=*/true));
        // Both of ML-DSA-65 exist
        BOOST_REQUIRE(wallet->SetActiveQuantumScheme(OutputType::QUANTUM, pq::kSchemePrefixMLDSA65));
        BOOST_REQUIRE(wallet->SetActiveQuantumScheme(OutputType::QUANTUM, pq::kSchemePrefixMLDSA44));
    }
    BOOST_REQUIRE(wallet->Lock());
    LOCK(wallet->cs_wallet);
    const auto first{std::pair{wallet->GetScriptPubKeyMan(OutputType::QUANTUM, false), wallet->GetScriptPubKeyMan(OutputType::QUANTUM, true)}};
    const size_t count{wallet->GetAllScriptPubKeyMans().size()};
    for (const uint8_t prefix : {pq::kSchemePrefixFalcon512, pq::kSchemePrefixMLDSA87}) {
        BOOST_CHECK(wallet->QuantumSchemeNeedsKeys(OutputType::QUANTUM, prefix));
        const auto failed{wallet->SetActiveQuantumScheme(OutputType::QUANTUM, prefix)};
        BOOST_CHECK(!failed);
        BOOST_CHECK_EQUAL(util::ErrorString(failed).original, "The wallet is locked: the keys of a new PQ descriptor cannot be derived");
        BOOST_CHECK((std::pair{wallet->GetScriptPubKeyMan(OutputType::QUANTUM, false), wallet->GetScriptPubKeyMan(OutputType::QUANTUM, true)} == first));
        BOOST_CHECK_EQUAL(wallet->GetAllScriptPubKeyMans().size(), count);
    }
    // A scheme that has its descriptors needs no passphrase
    BOOST_CHECK(!wallet->QuantumSchemeNeedsKeys(OutputType::QUANTUM, pq::kSchemePrefixMLDSA65));
    const auto set{wallet->SetActiveQuantumScheme(OutputType::QUANTUM, pq::kSchemePrefixMLDSA65)};
    BOOST_REQUIRE(set);
    BOOST_CHECK(*set);
    BOOST_CHECK(wallet->GetActiveQuantumScheme(OutputType::QUANTUM, true) == std::optional<uint8_t>{pq::kSchemePrefixMLDSA65});
}

BOOST_FIXTURE_TEST_CASE(progress_steps, NewWalletSetup)
{
    const auto run{[&](CWallet::KeyProgress route) {
        ProgressLog log{wallet.get()};
        const ProgressLog::Reports& reports{route == CWallet::KeyProgress::WALLET ? log.wallet_reports : log.node_reports};
        const ProgressLog::Reports& other{route == CWallet::KeyProgress::WALLET ? log.node_reports : log.wallet_reports};
        // Not started: steps and the end say nothing
        wallet->WalletCreationProgressStep();
        wallet->FinishWalletCreationProgress();
        BOOST_CHECK(!wallet->StartWalletCreationProgress(0, "none", route));
        wallet->WalletCreationProgressStep();
        BOOST_CHECK(reports.empty());

        BOOST_CHECK(wallet->StartWalletCreationProgress(1000, "title", route));
        BOOST_CHECK((ProgressLog::Percents(reports) == std::vector<int>{0}));
        // The first step shows that something happens; the same number is not reported twice
        wallet->WalletCreationProgressStep();
        BOOST_CHECK((ProgressLog::Percents(reports) == std::vector<int>{0, 1}));
        for (int i{0}; i < 18; ++i) wallet->WalletCreationProgressStep();
        BOOST_CHECK((ProgressLog::Percents(reports) == std::vector<int>{0, 1}));
        wallet->WalletCreationProgressStep();
        BOOST_CHECK((ProgressLog::Percents(reports) == std::vector<int>{0, 1, 2}));
        // A second report does not start while one is under way, and does not end it
        {
            CWallet::KeyProgressScope inner{*wallet, 5, "inner", route};
            BOOST_CHECK(!wallet->StartWalletCreationProgress(5, "another", route));
            wallet->WalletCreationProgressStep();
        }
        BOOST_CHECK((ProgressLog::Percents(reports) == std::vector<int>{0, 1, 2}));
        // More steps than were expected: 100 is the end only
        for (int i{0}; i < 2000; ++i) wallet->WalletCreationProgressStep();
        BOOST_CHECK_EQUAL(reports.size(), 100U);
        BOOST_CHECK_EQUAL(reports.back().second, 99);
        wallet->FinishWalletCreationProgress();
        BOOST_CHECK(ProgressLog::IsOneRun(reports, "title", 101));
        wallet->FinishWalletCreationProgress();
        wallet->WalletCreationProgressStep();
        BOOST_CHECK_EQUAL(reports.size(), 101U);
        BOOST_CHECK(other.empty());
        // The scope reports its start and its end
        {
            CWallet::KeyProgressScope scope{*wallet, 2, "scope", route};
            wallet->WalletCreationProgressStep();
        }
        BOOST_CHECK_EQUAL(reports.size(), 104U);
        BOOST_CHECK((reports.back() == std::pair<std::string, int>{"scope", 100}));
    }};
    run(CWallet::KeyProgress::WALLET);
    run(CWallet::KeyProgress::NODE);
}

// What the GUI asks for: a new receiving address of a scheme, with its label.
BOOST_FIXTURE_TEST_CASE(new_address_of_a_scheme, QuantumWalletSetup)
{
    const CKeyingMaterial seed{Seed(0xe0)};
    const auto address{[&](uint32_t scheme, uint32_t index) { return CTxDestination{WitnessV2ScriptHash{KeyScript(seed, 10002, 1, scheme, /*change=*/0, index)}}; }};
    const auto error{[](const util::Result<CTxDestination>& result) { return result ? std::string{"no error"} : util::ErrorString(result).original; }};
    LOCK(wallet->cs_wallet);

    // No descriptor of the address type in use: no address, and none is made.
    const std::set<uint256> ids_before{wallet->GetScriptPubKeyManIDs()};
    BOOST_CHECK_EQUAL(error(wallet->GetNewDestination(OutputType::QUANTUM, "label", 9)), "Error: No quantum addresses available.");
    BOOST_CHECK(wallet->GetScriptPubKeyManIDs() == ids_before);

    BOOST_REQUIRE(wallet->CreateQuantumScriptPubKeyMans(SeedID(seed), seed, {{OutputType::QUANTUM, false, 9}, {OutputType::QUANTUM, true, 9}}, nullptr, CWallet::QuantumActivation::IF_NONE));
    const std::set<uint256> ids_made{wallet->GetScriptPubKeyManIDs()};

    // The scheme that the address type uses: the next address of its descriptor, as without a scheme.
    const auto first{wallet->GetNewDestination(OutputType::QUANTUM, "first", 9)};
    BOOST_REQUIRE(first);
    BOOST_CHECK(*first == address(9, 0));
    const auto usual{wallet->GetNewDestination(OutputType::QUANTUM, "usual")};
    BOOST_REQUIRE(usual);
    BOOST_CHECK(*usual == address(9, 1));
    BOOST_CHECK(wallet->GetScriptPubKeyManIDs() == ids_made);

    // Another scheme: its own descriptor, made once, and not the one in use afterwards.
    const auto falcon{wallet->GetNewDestination(OutputType::QUANTUM, "falcon", 7)};
    BOOST_REQUIRE(falcon);
    BOOST_CHECK(*falcon == address(7, 0));
    BOOST_CHECK_EQUAL(wallet->GetScriptPubKeyManIDs().size(), ids_made.size() + 1);
    const auto falcon_again{wallet->GetNewDestination(OutputType::QUANTUM, "", 7)};
    BOOST_REQUIRE(falcon_again);
    BOOST_CHECK(*falcon_again == address(7, 1));
    BOOST_CHECK_EQUAL(wallet->GetScriptPubKeyManIDs().size(), ids_made.size() + 1);
    BOOST_CHECK(wallet->GetActiveQuantumScheme(OutputType::QUANTUM, /*internal=*/false) == std::optional<uint8_t>{9});
    const auto after{wallet->GetNewDestination(OutputType::QUANTUM, "")};
    BOOST_REQUIRE(after);
    BOOST_CHECK(*after == address(9, 2));

    // The addresses are receiving addresses with their labels.
    for (const auto& [dest, label] : {std::pair{*first, "first"}, std::pair{*falcon, "falcon"}, std::pair{*falcon_again, ""}}) {
        const CAddressBookData* entry{wallet->FindAddressBookEntry(dest)};
        BOOST_REQUIRE(entry);
        BOOST_CHECK_EQUAL(entry->GetLabel(), label);
        BOOST_CHECK(entry->purpose == AddressPurpose::RECEIVE);
        BOOST_CHECK(wallet->IsMine(dest));
    }

    // What is refused: a scheme for another address type, a scheme that is not known, an address type without a descriptor in use.
    const std::set<uint256> ids_now{wallet->GetScriptPubKeyManIDs()};
    for (const OutputType type : OUTPUT_TYPES) {
        BOOST_CHECK_EQUAL(error(wallet->GetNewDestination(type, "", 9)), "A signature scheme is chosen for the post-quantum address types only");
    }
    for (const uint8_t scheme : {0, 6, 12, 255}) {
        BOOST_CHECK_EQUAL(error(wallet->GetNewDestination(OutputType::QUANTUM, "", scheme)), "The signature scheme is not known");
    }
    BOOST_CHECK_EQUAL(error(wallet->GetNewDestination(OutputType::QUANTUM_HYBRID, "", 9)), "Error: No quantum-hybrid addresses available.");
    BOOST_CHECK(wallet->GetScriptPubKeyManIDs() == ids_now);
}

BOOST_FIXTURE_TEST_CASE(new_address_of_a_scheme_before_activation, MainNetQuantumWalletSetup)
{
    const std::string refusal{"Error: Post-quantum addresses are not given before the deployment quantum_bells is active on the block chain. Until then anyone could spend the coins sent to them"};
    const CKeyingMaterial seed{Seed(0xe8)};
    LOCK(wallet->cs_wallet);
    BOOST_REQUIRE(wallet->CreateQuantumScriptPubKeyMans(SeedID(seed), seed, {{OutputType::QUANTUM, false, 9}, {OutputType::QUANTUM, true, 9}}, nullptr, CWallet::QuantumActivation::IF_NONE));
    const std::set<uint256> ids{wallet->GetScriptPubKeyManIDs()};
    for (const uint8_t scheme : {7, 9}) {
        const auto refused{wallet->GetNewDestination(OutputType::QUANTUM, "", scheme)};
        BOOST_REQUIRE(!refused);
        BOOST_CHECK_EQUAL(util::ErrorString(refused).original, refusal);
    }
    // No descriptor of the other scheme was made for an address that is not given.
    BOOST_CHECK(wallet->GetScriptPubKeyManIDs() == ids);
}

// Bells: the post-quantum public keys that the wallet file keeps are compared with the keys that
// the seed gives, when the wallet is loaded, when it is unlocked, and when a descriptor comes
// with them (DescriptorScriptPubKeyMan::VerifyQuantumCache).
std::ostream& operator<<(std::ostream& os, QuantumCacheState state)
{
    switch (state) {
    case QuantumCacheState::UNVERIFIED: return os << "UNVERIFIED";
    case QuantumCacheState::VERIFIED: return os << "VERIFIED";
    case QuantumCacheState::INVALID: return os << "INVALID";
    }
    return os << "?";
}

namespace {
struct CachedKeys {
    uint256 receive_id;            //!< the descriptor that gives the receiving addresses of the type quantum
    uint256 change_id;
    uint32_t key_exp;              //!< where its PQ key stands in the descriptor
    int32_t range_end;
    std::vector<unsigned char> other_key; //!< a PQ public key of the same scheme and seed, of another path
    WalletDescriptor receive;      //!< with its cache
    std::string receive_with_seed; //!< the descriptor with the seed in it
};

CachedKeys GetCachedKeys(CWallet& wallet)
{
    LOCK(wallet.cs_wallet);
    auto* receive{dynamic_cast<DescriptorScriptPubKeyMan*>(wallet.GetScriptPubKeyMan(OutputType::QUANTUM, /*internal=*/false))};
    auto* change{dynamic_cast<DescriptorScriptPubKeyMan*>(wallet.GetScriptPubKeyMan(OutputType::QUANTUM, /*internal=*/true))};
    BOOST_REQUIRE(receive && change);
    LOCK2(receive->cs_desc_man, change->cs_desc_man);
    const auto receive_keys{receive->GetWalletDescriptor().cache.GetCachedDerivedQuantumPubKeys()};
    const auto change_keys{change->GetWalletDescriptor().cache.GetCachedDerivedQuantumPubKeys()};
    BOOST_REQUIRE_EQUAL(receive_keys.size(), 1U);
    BOOST_REQUIRE_EQUAL(change_keys.size(), 1U);
    CachedKeys out{receive->GetID(), change->GetID(), receive_keys.begin()->first, receive->GetWalletDescriptor().GetEnd(),
                   change_keys.begin()->second.at(0), receive->GetWalletDescriptor(), {}};
    BOOST_REQUIRE_EQUAL(out.other_key.size(), receive_keys.begin()->second.at(0).size());
    BOOST_REQUIRE(out.other_key != receive_keys.begin()->second.at(0));
    BOOST_REQUIRE(wallet.IsLocked() || receive->GetDescriptorString(out.receive_with_seed, /*priv=*/true));
    return out;
}

void ReplaceCachedKey(WalletDatabase& database, const CachedKeys& keys, uint32_t index)
{
    BOOST_REQUIRE(WalletBatch(database).WriteDescriptorQuantumPubKeyCache(keys.other_key, keys.receive_id, keys.key_exp, index));
}

CWalletTx PaymentTo(const CScript& script)
{
    CMutableTransaction tx;
    tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
    tx.vout.emplace_back(COIN, script);
    return CWalletTx{MakeTransactionRef(tx), TxStateInactive{}};
}

std::map<uint256, QuantumCacheState> CacheStates(CWallet& wallet)
{
    LOCK(wallet.cs_wallet);
    std::map<uint256, QuantumCacheState> states;
    for (ScriptPubKeyMan* spkm : wallet.GetAllScriptPubKeyMans()) {
        states.emplace(spkm->GetID(), Assert(dynamic_cast<DescriptorScriptPubKeyMan*>(spkm))->GetQuantumCacheState());
    }
    return states;
}

size_t CountStates(const std::map<uint256, QuantumCacheState>& states, QuantumCacheState state)
{
    return std::ranges::count_if(states, [&](const auto& item) { return item.second == state; });
}
} // namespace

BOOST_FIXTURE_TEST_CASE(quantum_cache_compared_at_load, NewWalletSetup)
{
    const CachedKeys keys{GetCachedKeys(*wallet)};
    // The keys of a wallet that was made in this run were derived from the seed
    BOOST_CHECK_EQUAL(CountStates(CacheStates(*wallet), QuantumCacheState::VERIFIED), 12U);

    // The file as it is: the wallet has its seed at hand, and all keys are compared
    {
        ASSERT_DEBUG_LOG("Compared 12 post-quantum public keys of the wallet file with their seeds");
        auto loaded{TestLoadWallet(DuplicateMockDatabase(wallet->GetDatabase()), context)};
        BOOST_CHECK_EQUAL(CountStates(CacheStates(*loaded), QuantumCacheState::VERIFIED), 12U);
        BOOST_CHECK(loaded->GetNewDestination(OutputType::QUANTUM, ""));
        TestUnloadWallet(std::move(loaded));
    }

    // Another key of the same scheme in the place of the first item, of the last, and of one
    // that the range does not have yet (the refill would take it from the cache)
    for (const int32_t index : {0, keys.range_end - 1, keys.range_end + 4}) {
        auto database{DuplicateMockDatabase(wallet->GetDatabase())};
        ReplaceCachedKey(*database, keys, index);
        ASSERT_DEBUG_LOG(strprintf("Error: a post-quantum public key kept for descriptor %s is not the key that its seed gives", keys.receive_id.ToString()));
        bilingual_str error;
        std::vector<bilingual_str> warnings;
        const auto loaded{CWallet::LoadExisting(context, "", std::move(database), error, warnings)};
        BOOST_CHECK(!loaded);
        BOOST_CHECK_MESSAGE(error.original.find("Wallet corrupted") != std::string::npos, error.original);
    }
}

BOOST_FIXTURE_TEST_CASE(quantum_cache_compared_on_load_warning, NewWalletSetup)
{
    const CachedKeys keys{GetCachedKeys(*wallet)};
    for (const DBErrors result : {DBErrors::LOAD_OK, DBErrors::NONCRITICAL_ERROR, DBErrors::NEED_RESCAN}) {
        for (const bool wrong_key : {false, true}) {
            auto database{DuplicateMockDatabase(wallet->GetDatabase())};
            if (result == DBErrors::NONCRITICAL_ERROR) {
                // Too short to read the next order position.
                BOOST_REQUIRE(database->MakeBatch()->Write(DBKeys::ORDERPOSNEXT, uint8_t{0}));
            } else if (result == DBErrors::NEED_RESCAN) {
                // A readable transaction stored under the wrong txid.
                BOOST_REQUIRE(database->MakeBatch()->Write(std::make_pair(DBKeys::TX, Txid{}), PaymentTo(CScript{} << OP_TRUE)));
            }
            if (wrong_key) ReplaceCachedKey(*database, keys, 0);
            CWallet loaded{m_node.chain.get(), "", std::move(database)};
            const DBErrors expected{wrong_key ? DBErrors::CORRUPT : result};
            BOOST_CHECK_EQUAL(WalletBatch(loaded.GetDatabase()).LoadWallet(&loaded), expected);
        }
    }
}

BOOST_FIXTURE_TEST_CASE(quantum_mixed_records_at_load, NewWalletSetup)
{
    for (const auto type : {OutputType::QUANTUM, OutputType::QUANTUM_HYBRID}) {
        auto* spkm{dynamic_cast<DescriptorScriptPubKeyMan*>(wallet->GetScriptPubKeyMan(type, /*internal=*/false))};
        BOOST_REQUIRE(spkm);
        const auto id{spkm->GetID()};
        const auto seed_ids{spkm->GetQuantumSeedIDs()};
        BOOST_REQUIRE_EQUAL(seed_ids.size(), 1U);
        const auto& seed_id{*seed_ids.begin()};
        const auto seed{*Assert(spkm->GetQuantumSeed(seed_id))};
        std::vector<unsigned char> crypted;
        BOOST_REQUIRE(EncryptSecret(CKeyingMaterial(32, 0x55), seed, seed_id, crypted));
        const auto scripts{spkm->GetScriptPubKeys()};
        BOOST_REQUIRE(!scripts.empty());
        const auto& script{*scripts.begin()};
        const auto payment{PaymentTo(script)};
        auto database{DuplicateMockDatabase(wallet->GetDatabase())};
        {
            WalletBatch batch{*database};
            // An inactive descriptor so loading continues to the transaction even if the manager is rejected.
            BOOST_REQUIRE(batch.EraseActiveScriptPubKeyMan(static_cast<uint8_t>(type), /*internal=*/false));
            BOOST_REQUIRE(batch.WriteCryptedDescriptorQuantumSeed(id, seed_id, crypted));
            // Restore the plain seed for the PQ descriptor. The hybrid already has a plain EC key.
            if (type == OutputType::QUANTUM) BOOST_REQUIRE(batch.WriteDescriptorQuantumSeed(id, seed_id, seed));
            BOOST_REQUIRE(batch.WriteFullTx(payment));
        }
        ASSERT_DEBUG_LOG("Wallet contains both unencrypted and encrypted keys");
        CWallet loaded{m_node.chain.get(), "", std::move(database)};
        BOOST_CHECK_EQUAL(WalletBatch(loaded.GetDatabase()).LoadWallet(&loaded), DBErrors::CORRUPT);
        LOCK(loaded.cs_wallet);
        BOOST_CHECK(loaded.GetWalletTx(payment.GetHash()));
        BOOST_CHECK(loaded.GetScriptPubKeyMans(script).empty());
    }
}

BOOST_FIXTURE_TEST_CASE(quantum_cache_compared_at_unlock, NewWalletSetup)
{
    BOOST_REQUIRE(wallet->EncryptWallet("passphrase"));
    const CachedKeys keys{GetCachedKeys(*wallet)};

    // The file as it is. Locked, the wallet has the keys of the file and nothing to compare them with.
    {
        auto loaded{TestLoadWallet(DuplicateMockDatabase(wallet->GetDatabase()), context)};
        const auto locked{CacheStates(*loaded)};
        BOOST_CHECK_EQUAL(locked.at(keys.receive_id), QuantumCacheState::UNVERIFIED);
        BOOST_CHECK_EQUAL(locked.at(keys.change_id), QuantumCacheState::UNVERIFIED);
        BOOST_CHECK_GE(CountStates(locked, QuantumCacheState::UNVERIFIED), 4U);
        BOOST_CHECK_EQUAL(CountStates(locked, QuantumCacheState::INVALID), 0U);
        // It gives addresses from them
        BOOST_CHECK(loaded->GetNewDestination(OutputType::QUANTUM, ""));
        {
            ASSERT_DEBUG_LOG("post-quantum public keys of the wallet file with their seeds");
            BOOST_REQUIRE(loaded->Unlock("passphrase"));
        }
        const auto unlocked{CacheStates(*loaded)};
        BOOST_CHECK_EQUAL(CountStates(unlocked, QuantumCacheState::VERIFIED), unlocked.size());
        // Once in a run
        BOOST_REQUIRE(loaded->Lock());
        BOOST_REQUIRE(loaded->Unlock("passphrase"));
        BOOST_CHECK(CacheStates(*loaded) == unlocked);
        BOOST_CHECK(loaded->GetNewDestination(OutputType::QUANTUM, ""));
        TestUnloadWallet(std::move(loaded));
    }

    // Another key of the same scheme in the place of the second item
    auto database{DuplicateMockDatabase(wallet->GetDatabase())};
    ReplaceCachedKey(*database, keys, 1);
    auto loaded{TestLoadWallet(std::move(database), context)};
    BOOST_REQUIRE(loaded->IsLocked());
    BOOST_CHECK_EQUAL(CacheStates(*loaded).at(keys.receive_id), QuantumCacheState::UNVERIFIED);
    const auto wrong_passphrase{loaded->Unlock("another")};
    BOOST_CHECK(!wrong_passphrase);
    BOOST_CHECK_EQUAL(CacheStates(*loaded).at(keys.receive_id), QuantumCacheState::UNVERIFIED);
    for (int i{0}; i < 2; ++i) {
        BOOST_CHECK_EXCEPTION((void)loaded->Unlock("passphrase"), std::runtime_error,
                              HasReason("Error unlocking wallet: post-quantum keys kept in the wallet file are not the keys of its seed. Your wallet file may be corrupt."));
        // Not unlocked, and the descriptor with the wrong key is known; the others were compared
        BOOST_CHECK(loaded->IsLocked());
        const auto states{CacheStates(*loaded)};
        BOOST_CHECK_EQUAL(states.at(keys.receive_id), QuantumCacheState::INVALID);
        BOOST_CHECK_EQUAL(states.at(keys.change_id), QuantumCacheState::VERIFIED);
        BOOST_CHECK_EQUAL(CountStates(states, QuantumCacheState::INVALID), 1U);
        BOOST_CHECK_EQUAL(CountStates(states, QuantumCacheState::UNVERIFIED), 0U);
        // It gives no address and takes no keys; the other descriptors do
        const auto refused{loaded->GetNewDestination(OutputType::QUANTUM, "")};
        BOOST_REQUIRE(!refused);
        BOOST_CHECK_EQUAL(util::ErrorString(refused).original, "Error: Post-quantum keys kept in the wallet file are not the keys of its seed. The wallet file may be damaged.");
        LOCK(loaded->cs_wallet);
        auto* receive{Assert(dynamic_cast<DescriptorScriptPubKeyMan*>(loaded->GetScriptPubKeyMan(OutputType::QUANTUM, /*internal=*/false)))};
        BOOST_CHECK(!receive->CanGetAddresses());
        BOOST_CHECK(!receive->TopUp());
        BOOST_CHECK(Assert(loaded->GetScriptPubKeyMan(OutputType::QUANTUM, /*internal=*/true))->CanGetAddresses());
        BOOST_CHECK(Assert(loaded->GetScriptPubKeyMan(OutputType::BECH32, /*internal=*/false))->GetNewDestination(OutputType::BECH32));
    }
    TestUnloadWallet(std::move(loaded));
}

BOOST_FIXTURE_TEST_CASE(quantum_cache_without_the_seed, NewWalletSetup)
{
    // A descriptor with the keys and without the seed, as a wallet that only watches has it:
    // nothing to compare with, and the keys are used as they are, also another one.
    CachedKeys keys{GetCachedKeys(*wallet)};
    for (const bool another_key : {false, true}) {
        CWallet keystore(m_node.chain.get(), "", CreateMockableWalletDatabase());
        keystore.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        WalletDescriptor w_desc{keys.receive};
        if (another_key) w_desc.cache.CacheDerivedQuantumPubKey(keys.key_exp, 1, keys.other_key);
        const auto spkm{DescriptorScriptPubKeyMan::LoadFromStorage(keystore, keys.receive_id, w_desc, /*keypool_size=*/3, {}, {})};
        BOOST_CHECK_EQUAL(spkm->GetQuantumCacheState(), QuantumCacheState::UNVERIFIED);
        BOOST_CHECK(spkm->VerifyQuantumCache());
        BOOST_CHECK_EQUAL(spkm->GetQuantumCacheState(), QuantumCacheState::UNVERIFIED);
        BOOST_CHECK(spkm->GetNewDestination(OutputType::QUANTUM));
    }
}

BOOST_FIXTURE_TEST_CASE(quantum_cache_wrong_key_stops_the_descriptor, NewWalletSetup)
{
    // A descriptor with its seed at hand in a wallet that is not locked: with a wrong key it
    // gives no address and takes no keys, though it could make them.
    const CachedKeys keys{GetCachedKeys(*wallet)};
    QuantumSeedMap seeds;
    {
        LOCK(wallet->cs_wallet);
        const uint256 seed_id{*wallet->GetQuantumSeedIDs(/*active_only=*/true).begin()};
        seeds.emplace(seed_id, *Assert(wallet->GetQuantumSeed(seed_id)));
    }
    for (const bool another_key : {false, true}) {
        CWallet keystore(m_node.chain.get(), "", CreateMockableWalletDatabase());
        keystore.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        WalletDescriptor w_desc{keys.receive};
        if (another_key) w_desc.cache.CacheDerivedQuantumPubKey(keys.key_exp, 1, keys.other_key);
        const auto spkm{DescriptorScriptPubKeyMan::LoadFromStorage(keystore, keys.receive_id, w_desc, /*keypool_size=*/3, {}, {})};
        spkm->LoadQuantumSeeds(seeds, {});
        BOOST_CHECK_EQUAL(spkm->GetQuantumCacheState(), QuantumCacheState::UNVERIFIED);
        const int32_t end{spkm->GetEndRange()};
        BOOST_CHECK(spkm->CanGetAddresses());
        for (int i{0}; i < 2; ++i) {
            BOOST_CHECK_EQUAL(spkm->VerifyQuantumCache(), !another_key);
            BOOST_CHECK_EQUAL(spkm->GetQuantumCacheState(), another_key ? QuantumCacheState::INVALID : QuantumCacheState::VERIFIED);
            BOOST_CHECK_EQUAL(spkm->CanGetAddresses(), !another_key);
            // A pool of eight items after the next one (the first round takes one address)
            BOOST_CHECK_EQUAL(spkm->TopUp(8), !another_key);
            BOOST_CHECK_EQUAL(spkm->GetEndRange(), another_key ? end : keys.receive.GetNext() + i + 8);
            const auto dest{spkm->GetNewDestination(OutputType::QUANTUM)};
            BOOST_CHECK_EQUAL(bool{dest}, !another_key);
            if (another_key) BOOST_CHECK_EQUAL(util::ErrorString(dest).original, "Error: Post-quantum keys kept in the wallet file are not the keys of its seed. The wallet file may be damaged.");
        }
    }
}

BOOST_FIXTURE_TEST_CASE(quantum_cache_of_a_given_descriptor, NewWalletSetup)
{
    // A descriptor that comes with its seed and with keys in its cache
    const CachedKeys keys{GetCachedKeys(*wallet)};
    FlatSigningProvider seeds;
    std::string error;
    auto parsed{Parse(keys.receive_with_seed, seeds, error, /*require_checksum=*/true)};
    BOOST_REQUIRE_MESSAGE(parsed.size() == 1, error);
    BOOST_REQUIRE_EQUAL(seeds.quantum_seeds.size(), 1U);
    const std::shared_ptr<Descriptor> desc{std::move(parsed.at(0))};
    const auto given{[&](bool another_key) {
        WalletDescriptor w_desc(desc, 1, keys.receive.GetStart(), keys.receive.GetEnd(), keys.receive.GetNext());
        w_desc.cache = keys.receive.cache;
        if (another_key) w_desc.cache.CacheDerivedQuantumPubKey(keys.key_exp, 2, keys.other_key);
        return w_desc;
    }};

    auto database{std::make_unique<FaultInjectingDatabase>()};
    FaultInjectingDatabase& db{*database};
    CWallet keystore(m_node.chain.get(), "", std::move(database));
    keystore.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    keystore.m_keypool_size = 3;
    LOCK(keystore.cs_wallet);

    // With another key: not taken, and nothing of it is in the wallet file
    {
        WalletDescriptor w_desc{given(/*another_key=*/true)};
        BOOST_CHECK_EXCEPTION((void)keystore.AddWalletDescriptor(w_desc, seeds, "", /*internal=*/false), std::runtime_error,
                              HasReason("Post-quantum public keys of the descriptor are not the keys that its seed gives"));
        BOOST_CHECK(keystore.GetAllScriptPubKeyMans().empty());
        BOOST_CHECK(!db.HasRecordType(DBKeys::WALLETDESCRIPTOR));
        BOOST_CHECK(!db.HasRecordType("walletdescriptorqcache"));
        BOOST_CHECK(!db.HasRecordType("walletdescriptorqseed"));
    }
    // With its own keys: taken, and they count as compared
    DescriptorScriptPubKeyMan* spkm;
    {
        WalletDescriptor w_desc{given(/*another_key=*/false)};
        const auto added{keystore.AddWalletDescriptor(w_desc, seeds, "", /*internal=*/false)};
        BOOST_REQUIRE(added);
        spkm = &added->get();
        BOOST_CHECK_EQUAL(spkm->GetQuantumCacheState(), QuantumCacheState::VERIFIED);
        BOOST_CHECK(db.HasRecordType("walletdescriptorqcache"));
    }
    // (in a set that is ordered: two of the other kind, each with its own salt, do not compare)
    const auto scripts_of{[](const DescriptorScriptPubKeyMan& m) {
        const auto all{m.GetScriptPubKeys()};
        return std::set<CScript>{all.begin(), all.end()};
    }};
    const auto scripts{scripts_of(*spkm)};
    BOOST_CHECK_EQUAL(scripts.size(), size_t(keys.receive.GetEnd()));
    // Given again with another key: refused, and the descriptor of the wallet is as it was
    {
        WalletDescriptor w_desc{given(/*another_key=*/true)};
        const auto updated{keystore.AddWalletDescriptor(w_desc, seeds, "", /*internal=*/false)};
        BOOST_REQUIRE(!updated);
        BOOST_CHECK_EQUAL(util::ErrorString(updated).original, "Post-quantum public keys of the descriptor are not the keys that its seed gives");
        BOOST_CHECK_EQUAL(spkm->GetQuantumCacheState(), QuantumCacheState::VERIFIED);
        BOOST_CHECK(scripts_of(*spkm) == scripts);
    }
    // and again with its own
    {
        WalletDescriptor w_desc{given(/*another_key=*/false)};
        BOOST_REQUIRE(keystore.AddWalletDescriptor(w_desc, seeds, "", /*internal=*/false));
        BOOST_CHECK_EQUAL(spkm->GetQuantumCacheState(), QuantumCacheState::VERIFIED);
        BOOST_CHECK(scripts_of(*spkm) == scripts);
    }

    // Given without the seed, to a wallet that only watches: nothing to compare with. The keys
    // are taken as they are, also another one, and they do not count as compared.
    for (const bool another_key : {false, true}) {
        CWallet watching(m_node.chain.get(), "", CreateMockableWalletDatabase());
        watching.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        watching.SetWalletFlag(WALLET_FLAG_DISABLE_PRIVATE_KEYS);
        watching.m_keypool_size = 3;
        LOCK(watching.cs_wallet);
        WalletDescriptor w_desc{keys.receive};
        if (another_key) w_desc.cache.CacheDerivedQuantumPubKey(keys.key_exp, 1, keys.other_key);
        const auto added{watching.AddWalletDescriptor(w_desc, FlatSigningProvider{}, "", /*internal=*/false)};
        BOOST_REQUIRE_MESSAGE(added, util::ErrorString(added).original);
        BOOST_CHECK_EQUAL(added->get().GetQuantumCacheState(), QuantumCacheState::UNVERIFIED);
        BOOST_CHECK(added->get().GetNewDestination(OutputType::QUANTUM));
    }
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace wallet
