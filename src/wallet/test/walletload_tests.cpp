// Copyright (c) 2022-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php.

#include <key.h>
#include <key_io.h>
#include <script/descriptor.h>
#include <wallet/crypter.h>
#include <wallet/scriptpubkeyman.h>
#include <wallet/test/util.h>
#include <wallet/wallet.h>
#include <wallet/walletdb.h>
#include <test/util/common.h>
#include <test/util/logging.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

namespace wallet {

BOOST_AUTO_TEST_SUITE(walletload_tests)

class DummyDescriptor final : public Descriptor {
private:
    std::string desc;
public:
    explicit DummyDescriptor(const std::string& descriptor) : desc(descriptor) {};
    ~DummyDescriptor() = default;

    std::string ToString(bool compat_format) const override { return desc; }
    std::string ToCanonicalString() const override { return desc; }
    std::optional<OutputType> GetOutputType() const override { return OutputType::UNKNOWN; }

    bool IsRange() const override { return true; }
    bool IsSolvable() const override { return false; }
    bool IsSingleType() const override { return true; }
    bool HavePrivateKeys(const SigningProvider&) const override { return false; }
    bool ToPrivateString(const SigningProvider& provider, std::string& out) const override { return false; }
    bool ToNormalizedString(const SigningProvider& provider, std::string& out, const DescriptorCache* cache = nullptr) const override { return false; }
    bool Expand(int pos, const SigningProvider& provider, std::vector<CScript>& output_scripts, FlatSigningProvider& out, DescriptorCache* write_cache = nullptr) const override { return false; };
    bool ExpandFromCache(int pos, const DescriptorCache& read_cache, std::vector<CScript>& output_scripts, FlatSigningProvider& out) const override { return false; }
    void ExpandPrivate(int pos, const SigningProvider& provider, FlatSigningProvider& out) const override {}
    std::optional<int64_t> ScriptSize() const override { return {}; }
    std::optional<int64_t> MaxSatisfactionWeight(bool) const override { return {}; }
    std::optional<int64_t> MaxSatisfactionElems() const override { return {}; }
    void GetPubKeys(std::set<CPubKey>& pubkeys, std::set<CExtPubKey>& ext_pubs) const override {}
    bool HasScripts() const override { return true; }
    std::vector<std::string> Warnings() const override { return {}; }
    uint32_t GetMaxKeyExpr() const override { return 0; }
    size_t GetKeyCount() const override { return 0; }
    bool CanSelfExpand() const final { return false; }
};

BOOST_FIXTURE_TEST_CASE(wallet_load_descriptors, TestingSetup)
{
    bilingual_str _error;
    std::vector<bilingual_str> _warnings;
    std::unique_ptr<WalletDatabase> database = CreateMockableWalletDatabase();
    {
        // Write unknown active descriptor
        WalletBatch batch(*database);
        std::string unknown_desc = "trx(tpubD6NzVbkrYhZ4Y4S7m6Y5s9GD8FqEMBy56AGphZXuagajudVZEnYyBahZMgHNCTJc2at82YX6s8JiL1Lohu5A3v1Ur76qguNH4QVQ7qYrBQx/86'/1'/0'/0/*)#8pn8tzdt";
        WalletDescriptor wallet_descriptor(std::make_shared<DummyDescriptor>(unknown_desc), 0, 0, 0, 0);
        BOOST_CHECK(batch.WriteDescriptor(uint256(), wallet_descriptor));
        BOOST_CHECK(batch.WriteActiveScriptPubKeyMan(static_cast<uint8_t>(OutputType::UNKNOWN), uint256(), false));
    }

    {
        // Now try to load the wallet and verify the error.
        const std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", std::move(database)));
        BOOST_CHECK_EQUAL(wallet->PopulateWalletFromDB(_error, _warnings), DBErrors::UNKNOWN_DESCRIPTOR);
    }

    // Test 2
    // Now write a valid descriptor with a different ID which must be accepted
    database = CreateMockableWalletDatabase();

    {
        // Write valid descriptor with arbitrary ID
        WalletBatch batch(*database);
        std::string desc = "wpkh([d34db33f/84h/0h/0h]xpub6DJ2dNUysrn5Vt36jH2KLBT2i1auw1tTSSomg8PhqNiUtx8QX2SvC9nrHu81fT41fvDUnhMjEzQgXnQjKEu3oaqMSzhSrHMxyyoEAmUHQbY/0/*)#cjjspncu";
        WalletDescriptor wallet_descriptor(std::make_shared<DummyDescriptor>(desc), 0, 0, 0, 0);
        BOOST_CHECK(batch.WriteDescriptor(uint256::ONE, wallet_descriptor));
    }

    {
        // Now try to load the wallet and verify the result.
        const std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", std::move(database)));
        BOOST_CHECK_EQUAL(wallet->PopulateWalletFromDB(_error, _warnings), DBErrors::LOAD_OK);
    }
}

// Bells: the records of the seed of PQ keys are checked when the wallet is loaded.
BOOST_FIXTURE_TEST_CASE(wallet_load_quantum_seeds, TestingSetup)
{
    const std::string seed_hex{"606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f"};
    const CKey ec_key{GenerateRandomKey()};

    struct Parsed {
        std::shared_ptr<Descriptor> desc;
        uint256 id;
        uint256 seed_id;
        CKeyingMaterial seed;
        std::string with_secrets;
    };
    const auto parse{[](const std::string& text, const uint256& id) {
        FlatSigningProvider keys;
        std::string error;
        auto descs{Parse(text, keys, error, /*require_checksum=*/false)};
        BOOST_REQUIRE_EQUAL(descs.size(), 1U);
        BOOST_REQUIRE_EQUAL(keys.quantum_seeds.size(), 1U);
        Parsed out;
        out.desc = std::move(descs.at(0));
        out.id = id; // The wallet takes the id of the record
        out.seed_id = keys.quantum_seeds.begin()->first;
        out.seed = keys.quantum_seeds.begin()->second;
        BOOST_REQUIRE(out.desc->ToPrivateString(keys, out.with_secrets));
        return out;
    }};
    const Parsed pq{parse("qsh(pk(pqhdseed(" + seed_hex + ")/10002h/1h/9h/0h/0h/*h))", uint256::ONE)};
    const Parsed hybrid{parse("qsh(and(" + EncodeSecret(ec_key) + ",pqhdseed(" + seed_hex + ")/10003h/1h/7h/0h/0h/*h))", uint256{2})};
    BOOST_CHECK(pq.seed_id == hybrid.seed_id);

    enum class Record { SEED, OTHER_SEED, SHORT_SEED, CRYPTED_SEED, EC_KEY };
    struct Loaded {
        DBErrors result;
        bool have_private{false};
        bool have_crypted{false};
        std::string with_secrets;
    };
    const auto load{[&](const Parsed& parsed, const std::vector<Record>& records) {
        std::unique_ptr<WalletDatabase> database{CreateMockableWalletDatabase()};
        {
            WalletBatch batch(*database);
            // An empty range: the wallet has no public keys to load for it.
            WalletDescriptor wallet_descriptor(parsed.desc, 0, 0, 0, 0);
            BOOST_CHECK(batch.WriteDescriptor(parsed.id, wallet_descriptor));
            for (const Record record : records) {
                switch (record) {
                case Record::SEED:
                    BOOST_CHECK(batch.WriteDescriptorQuantumSeed(parsed.id, parsed.seed_id, parsed.seed));
                    break;
                case Record::OTHER_SEED:
                    BOOST_CHECK(batch.WriteDescriptorQuantumSeed(parsed.id, parsed.seed_id, CKeyingMaterial(32, 0x11)));
                    break;
                case Record::SHORT_SEED:
                    BOOST_CHECK(batch.WriteDescriptorQuantumSeed(parsed.id, parsed.seed_id, CKeyingMaterial(parsed.seed.begin(), parsed.seed.begin() + 31)));
                    break;
                case Record::CRYPTED_SEED:
                    BOOST_CHECK(batch.WriteCryptedDescriptorQuantumSeed(parsed.id, parsed.seed_id, std::vector<unsigned char>(48, 0x22)));
                    break;
                case Record::EC_KEY:
                    BOOST_CHECK(batch.WriteDescriptorKey(parsed.id, ec_key.GetPubKey(), ec_key.GetPrivKey()));
                    break;
                }
            }
        }
        bilingual_str error;
        std::vector<bilingual_str> warnings;
        const std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", std::move(database)));
        Loaded loaded;
        loaded.result = wallet->PopulateWalletFromDB(error, warnings);
        if (loaded.result == DBErrors::LOAD_OK) {
            LOCK(wallet->cs_wallet);
            const auto* spkm{dynamic_cast<DescriptorScriptPubKeyMan*>(wallet->GetScriptPubKeyMan(parsed.id))};
            BOOST_REQUIRE(spkm);
            loaded.have_private = spkm->HavePrivateKeys();
            loaded.have_crypted = spkm->HaveCryptedKeys();
            if (!spkm->GetDescriptorString(loaded.with_secrets, /*priv=*/true)) loaded.with_secrets.clear();
        }
        return loaded;
    }};

    // No seed: the descriptor loads, and has no secret.
    Loaded loaded{load(pq, {})};
    BOOST_CHECK(loaded.result == DBErrors::LOAD_OK);
    BOOST_CHECK(!loaded.have_private);
    BOOST_CHECK(loaded.with_secrets.empty());

    // The seed in the clear.
    loaded = load(pq, {Record::SEED});
    BOOST_CHECK(loaded.result == DBErrors::LOAD_OK);
    BOOST_CHECK(loaded.have_private);
    BOOST_CHECK(!loaded.have_crypted);
    BOOST_CHECK_EQUAL(loaded.with_secrets, pq.with_secrets);
    BOOST_CHECK(loaded.with_secrets.find("pqhdseed(" + seed_hex + ")") != std::string::npos);

    // A record that is not the seed of its id.
    BOOST_CHECK(load(pq, {Record::OTHER_SEED}).result == DBErrors::CORRUPT);
    BOOST_CHECK(load(pq, {Record::SHORT_SEED}).result == DBErrors::CORRUPT);

    // The encrypted seed: loaded, and not given out without the key of the wallet.
    loaded = load(pq, {Record::CRYPTED_SEED});
    BOOST_CHECK(loaded.result == DBErrors::LOAD_OK);
    BOOST_CHECK(loaded.have_private);
    BOOST_CHECK(loaded.have_crypted);
    BOOST_CHECK(loaded.with_secrets.empty());

    // A wallet has its secrets either all in the clear or all encrypted.
    BOOST_CHECK(load(pq, {Record::CRYPTED_SEED, Record::SEED}).result == DBErrors::CORRUPT);
    loaded = load(hybrid, {Record::EC_KEY, Record::SEED});
    BOOST_CHECK(loaded.result == DBErrors::LOAD_OK);
    BOOST_CHECK_EQUAL(loaded.with_secrets, hybrid.with_secrets);
    BOOST_CHECK(load(hybrid, {Record::EC_KEY, Record::CRYPTED_SEED}).result == DBErrors::CORRUPT);
    // With one of the two secrets only, the descriptor is given out with that one, as for other descriptors.
    std::string with_ec_key{hybrid.desc->ToString()};
    with_ec_key.resize(with_ec_key.find('#') + 1);
    const std::string ec_pubkey_hex{HexStr(ec_key.GetPubKey())};
    BOOST_REQUIRE(with_ec_key.starts_with("qsh(and(" + ec_pubkey_hex + ",pqhd("));
    with_ec_key.replace(with_ec_key.find(ec_pubkey_hex), ec_pubkey_hex.size(), EncodeSecret(ec_key));
    loaded = load(hybrid, {Record::EC_KEY});
    BOOST_CHECK(loaded.result == DBErrors::LOAD_OK);
    BOOST_CHECK(loaded.have_private);
    BOOST_CHECK(loaded.with_secrets.starts_with(with_ec_key));
    BOOST_CHECK(loaded.with_secrets.find("pqhdseed") == std::string::npos);
    loaded = load(hybrid, {Record::SEED});
    BOOST_CHECK(loaded.result == DBErrors::LOAD_OK);
    BOOST_CHECK(loaded.have_private);
    BOOST_CHECK(loaded.with_secrets.starts_with("qsh(and(" + ec_pubkey_hex + ",pqhdseed(" + seed_hex + ")/10003h/1h/7h/0h/0h/*h))#"));
}

BOOST_FIXTURE_TEST_CASE(wallet_load_descriptor_cache_invalid_xpub_size, TestingSetup)
{
    // A cache record whose serialized xpub is shorter than BIP32_EXTKEY_SIZE must be
    // rejected as corruption, otherwise CExtPubKey::Decode() reads past the buffer.
    bilingual_str error;
    std::vector<bilingual_str> warnings;

    const std::string desc_str = "wpkh([d34db33f/84h/0h/0h]xpub6DJ2dNUysrn5Vt36jH2KLBT2i1auw1tTSSomg8PhqNiUtx8QX2SvC9nrHu81fT41fvDUnhMjEzQgXnQjKEu3oaqMSzhSrHMxyyoEAmUHQbY/0/*)#cjjspncu";
    FlatSigningProvider keys;
    std::string parse_error;
    std::vector<std::unique_ptr<Descriptor>> descs = Parse(desc_str, keys, parse_error, /*require_checksum=*/true);
    BOOST_REQUIRE_MESSAGE(descs.size() == 1, parse_error);
    std::shared_ptr<Descriptor> descriptor = std::move(descs.at(0));
    const uint256 desc_id = CompatDescriptorHash(*descriptor);

    auto make_db_with_short_cache_xpub = [&](const std::string& cache_type) {
        std::unique_ptr<WalletDatabase> database = CreateMockableWalletDatabase();
        {
            WalletBatch batch(*database);
            WalletDescriptor wallet_descriptor(descriptor, 0, 0, 0, 0);
            BOOST_CHECK(batch.WriteDescriptor(desc_id, wallet_descriptor));
        }
        const std::vector<unsigned char> short_xpub(BIP32_EXTKEY_SIZE - 1, 0);
        std::unique_ptr<DatabaseBatch> raw = database->MakeBatch();
        BOOST_CHECK(raw->Write(std::make_pair(std::make_pair(cache_type, desc_id), uint32_t{0}), short_xpub));
        return database;
    };

    {
        std::unique_ptr<WalletDatabase> database = make_db_with_short_cache_xpub("walletdescriptorcache");
        ASSERT_DEBUG_LOG("descriptor cache xpub has invalid size");
        const std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", std::move(database)));
        BOOST_CHECK_EQUAL(wallet->PopulateWalletFromDB(error, warnings), DBErrors::CORRUPT);
    }

    {
        std::unique_ptr<WalletDatabase> database = make_db_with_short_cache_xpub("walletdescriptorlhcache");
        ASSERT_DEBUG_LOG("descriptor last hardened cache xpub has invalid size");
        const std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", std::move(database)));
        BOOST_CHECK_EQUAL(wallet->PopulateWalletFromDB(error, warnings), DBErrors::CORRUPT);
    }
}

// Bells: a descriptor record whose three numbers break their rule (WalletDescriptor::IsValidRange)
// is a damaged wallet file.
struct RangeTestRecord {
    std::string descriptor;
    uint64_t creation_time{0};
    int32_t next_index{0};
    int32_t range_start{0};
    int32_t range_end{0};
    SERIALIZE_METHODS(RangeTestRecord, obj) { READWRITE(obj.descriptor, obj.creation_time, obj.next_index, obj.range_start, obj.range_end); }
};

BOOST_FIXTURE_TEST_CASE(wallet_load_descriptor_range, TestingSetup)
{
    // A wallet file with the descriptor and its cache, and then the numbers of its record
    const auto load{[&](const std::string& text, int32_t start, int32_t end, int32_t next) {
        CWallet source(m_node.chain.get(), "", CreateMockableWalletDatabase());
        source.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        source.m_keypool_size = 10;
        uint256 id;
        std::string stored_text;
        {
            FlatSigningProvider keys;
            std::string error;
            auto descs{Parse(text, keys, error, /*require_checksum=*/false)};
            BOOST_REQUIRE_EQUAL(descs.size(), 1U);
            stored_text = descs.at(0)->ToString();
            WalletDescriptor w_desc(std::move(descs.at(0)), 1, 0, 0, 0);
            LOCK(source.cs_wallet);
            const auto added{source.AddWalletDescriptor(w_desc, keys, "", /*internal=*/false)};
            BOOST_REQUIRE(added);
            id = added->get().GetID();
        }
        std::unique_ptr<WalletDatabase> database{DuplicateMockDatabase(source.GetDatabase())};
        BOOST_REQUIRE(database->MakeBatch()->Write(std::make_pair(DBKeys::WALLETDESCRIPTOR, id), RangeTestRecord{stored_text, 1, next, start, end}));
        bilingual_str error;
        std::vector<bilingual_str> warnings;
        const std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", std::move(database)));
        return wallet->PopulateWalletFromDB(error, warnings);
    }};
    const std::string ranged{"wpkh([d34db33f/84h/0h/0h]xpub6DJ2dNUysrn5Vt36jH2KLBT2i1auw1tTSSomg8PhqNiUtx8QX2SvC9nrHu81fT41fvDUnhMjEzQgXnQjKEu3oaqMSzhSrHMxyyoEAmUHQbY/0/*)"};
    const std::string single{"wpkh(" + HexStr(GenerateRandomKey().GetPubKey()) + ")"};
    // start, end, next
    BOOST_CHECK_EQUAL(load(ranged, 0, 0, 0), DBErrors::LOAD_OK);
    BOOST_CHECK_EQUAL(load(ranged, 0, 3, 0), DBErrors::LOAD_OK);
    BOOST_CHECK_EQUAL(load(ranged, 0, 3, 3), DBErrors::LOAD_OK);
    BOOST_CHECK_EQUAL(load(ranged, 5, 8, 6), DBErrors::LOAD_OK);
    BOOST_CHECK_EQUAL(load(single, 0, 1, 0), DBErrors::LOAD_OK);
    BOOST_CHECK_EQUAL(load(single, 0, 1, 1), DBErrors::LOAD_OK);
    BOOST_CHECK_EQUAL(load(single, 0, 0, 0), DBErrors::LOAD_OK);
    BOOST_CHECK_EQUAL(load(single, 7, 9, 1), DBErrors::LOAD_OK);
    for (const auto& [start, end, next] : {std::tuple{5, 8, 4}, std::tuple{0, 3, 4}, std::tuple{-1, 3, 0}, std::tuple{0, 0, 1}, std::tuple{8, 5, 6}, std::tuple{-9, -3, -5}}) {
        ASSERT_DEBUG_LOG(strprintf("Error: Invalid range of a descriptor in wallet  (start %d, next %d, end %d)", start, next, end));
        BOOST_CHECK_EQUAL(load(ranged, start, end, next), DBErrors::CORRUPT);
    }
    for (const int32_t next : {2, -1}) {
        ASSERT_DEBUG_LOG(strprintf("Error: Invalid range of a descriptor in wallet  (start 0, next %d, end 1)", next));
        BOOST_CHECK_EQUAL(load(single, 0, 1, next), DBErrors::CORRUPT);
    }
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace wallet
