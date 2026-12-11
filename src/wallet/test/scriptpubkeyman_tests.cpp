// Copyright (c) 2020-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <key.h>
#include <key_io.h>
#include <test/util/common.h>
#include <test/util/setup_common.h>
#include <script/descriptor.h>
#include <script/solver.h>
#include <serialize.h>
#include <util/check.h>
#include <wallet/scriptpubkeyman.h>
#include <wallet/wallet.h>
#include <wallet/walletdb.h>
#include <wallet/walletutil.h>
#include <wallet/test/util.h>

#include <boost/test/unit_test.hpp>

namespace wallet {
BOOST_FIXTURE_TEST_SUITE(scriptpubkeyman_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(DescriptorScriptPubKeyManTests)
{
    std::unique_ptr<interfaces::Chain>& chain = m_node.chain;

    CWallet keystore(chain.get(), "", CreateMockableWalletDatabase());
    auto key_scriptpath = GenerateRandomKey();

    // Verify that a SigningProvider for a pubkey is only returned if its corresponding private key is available
    auto key_internal = GenerateRandomKey();
    std::string desc_str = "tr(" + EncodeSecret(key_internal) + ",pk(" + HexStr(key_scriptpath.GetPubKey()) + "))";
    auto spk_man1 = CreateDescriptor(keystore, desc_str, true);
    BOOST_CHECK(spk_man1 != nullptr);
    auto signprov_keypath_spendable = spk_man1->GetSigningProvider(key_internal.GetPubKey());
    BOOST_CHECK(signprov_keypath_spendable != nullptr);

    desc_str = "tr(" + HexStr(XOnlyPubKey::NUMS_H) + ",pk(" + HexStr(key_scriptpath.GetPubKey()) + "))";
    auto spk_man2 = CreateDescriptor(keystore, desc_str, true);
    BOOST_CHECK(spk_man2 != nullptr);
    auto signprov_keypath_nums_h = spk_man2->GetSigningProvider(XOnlyPubKey::NUMS_H.GetEvenCorrespondingCPubKey());
    BOOST_CHECK(signprov_keypath_nums_h == nullptr);
}

BOOST_AUTO_TEST_CASE(desc_spkm_topup_fail)
{
    // Attempting to construct a DescriptorSPKM that cannot be topped up (hardened derivation without private keys)
    // should throw even though it is valid and can be parsed
    CExtKey extkey;
    extkey.SetSeed(std::array<std::byte, 32>{});
    CWallet keystore(m_node.chain.get(), "", CreateMockableWalletDatabase());
    BOOST_CHECK_EXCEPTION(
        CreateDescriptor(keystore, "wpkh(" + EncodeExtPubKey(extkey.Neuter()) + "/*h)", /*success=*/true),
        std::runtime_error, HasReason("Could not top up scriptPubKeys"));
}

// Bells: the tests below are for the three numbers of a wallet descriptor
// (WalletDescriptor::IsValidRange) and for what the descriptor has expanded.
namespace {
struct RangeTestDescriptor {
    std::shared_ptr<Descriptor> desc;
    FlatSigningProvider keys;

    explicit RangeTestDescriptor(const std::string& text)
    {
        std::string error;
        auto parsed{Parse(text, keys, error, /*require_checksum=*/false)};
        BOOST_REQUIRE_MESSAGE(parsed.size() == 1, error);
        desc = std::move(parsed.at(0));
    }

    //! The script of an item, made without a wallet
    CScript ScriptAt(int index, const FlatSigningProvider& provider) const
    {
        std::vector<CScript> scripts;
        FlatSigningProvider out;
        BOOST_REQUIRE(desc->Expand(index, provider, scripts, out));
        return scripts.at(0);
    }
    CScript ScriptAt(int index) const { return ScriptAt(index, keys); }
};

//! The record of a descriptor as the wallet file has it
struct DescriptorRecord {
    std::string descriptor;
    uint64_t creation_time{0};
    int32_t next_index{0};
    int32_t range_start{0};
    int32_t range_end{0};
    SERIALIZE_METHODS(DescriptorRecord, obj) { READWRITE(obj.descriptor, obj.creation_time, obj.next_index, obj.range_start, obj.range_end); }
};

CExtKey RangeTestKey()
{
    CExtKey extkey;
    extkey.SetSeed(std::array<std::byte, 32>{});
    return extkey;
}
} // namespace

BOOST_AUTO_TEST_CASE(wallet_descriptor_range_rule)
{
    const RangeTestDescriptor ranged{"wpkh(" + EncodeExtPubKey(RangeTestKey().Neuter()) + "/*)"};
    const RangeTestDescriptor single{"wpkh(" + HexStr(GenerateRandomKey().GetPubKey()) + ")"};
    const auto valid{[](const RangeTestDescriptor& d, int32_t start, int32_t end, int32_t next) {
        return WalletDescriptor(d.desc, 0, start, end, next).HasValidRange();
    }};
    BOOST_CHECK(valid(ranged, 0, 0, 0));
    BOOST_CHECK(valid(ranged, 0, 10, 0));
    BOOST_CHECK(valid(ranged, 0, 10, 10)); // used up
    BOOST_CHECK(valid(ranged, 5, 10, 5));
    BOOST_CHECK(valid(ranged, 5, 5, 5));
    BOOST_CHECK(valid(ranged, 0, std::numeric_limits<int32_t>::max(), std::numeric_limits<int32_t>::max()));
    BOOST_CHECK(!valid(ranged, -1, 10, 0));
    BOOST_CHECK(!valid(ranged, -5, -1, -3));
    BOOST_CHECK(!valid(ranged, 5, 10, 4));
    BOOST_CHECK(!valid(ranged, 0, 10, 11));
    BOOST_CHECK(!valid(ranged, 0, 0, 1));
    BOOST_CHECK(!valid(ranged, 10, 5, 7));
    BOOST_CHECK(!valid(ranged, 0, -1, 0));
    // Not ranged: the one item 0, whatever start and end are
    BOOST_CHECK(valid(single, 0, 1, 0));
    BOOST_CHECK(valid(single, 0, 1, 1));
    BOOST_CHECK(valid(single, 0, 0, 0));
    BOOST_CHECK(valid(single, 7, 9, 1));
    BOOST_CHECK(!valid(single, 0, 1, 2));
    BOOST_CHECK(!valid(single, 0, 1, -1));

    // The next item does not leave the range
    {
        // A debug build aborts at a failed check; here the check is what is tested.
        test_only_CheckFailuresAreExceptionsNotAborts mock_checks{};
        WalletDescriptor used_up(ranged.desc, 0, 2, 3, 2);
        used_up.IncNext();
        BOOST_CHECK_EQUAL(used_up.GetNext(), 3);
        BOOST_CHECK_THROW(used_up.IncNext(), NonFatalCheckError);
        BOOST_CHECK_EQUAL(used_up.GetNext(), 3);
        used_up.DecNext();
        BOOST_CHECK_EQUAL(used_up.GetNext(), 2);
        BOOST_CHECK_THROW(used_up.DecNext(), NonFatalCheckError);
        BOOST_CHECK_EQUAL(used_up.GetNext(), 2);
        WalletDescriptor one(single.desc, 0, 0, 1, 0);
        one.IncNext();
        BOOST_CHECK_THROW(one.IncNext(), NonFatalCheckError);
        BOOST_CHECK_EQUAL(one.GetNext(), 1);
    }

    // A descriptor that breaks the rule is not taken into a wallet
    CWallet keystore(m_node.chain.get(), "", CreateMockableWalletDatabase());
    keystore.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    LOCK(keystore.cs_wallet);
    for (const auto& [start, end, next] : {std::tuple{5, 10, 4}, std::tuple{0, 10, 11}, std::tuple{-1, 10, 0}}) {
        WalletDescriptor w_desc(ranged.desc, 1, start, end, next);
        const auto added{keystore.AddWalletDescriptor(w_desc, ranged.keys, "", /*internal=*/false)};
        BOOST_REQUIRE(!added);
        BOOST_CHECK_EQUAL(util::ErrorString(added).original, strprintf("Invalid range of the descriptor (start %d, next %d, end %d)", start, next, end));
    }
    BOOST_CHECK(keystore.GetAllScriptPubKeyMans().empty());
    BOOST_CHECK_EXCEPTION(DescriptorScriptPubKeyMan::LoadFromStorage(keystore, uint256::ONE, *std::make_unique<WalletDescriptor>(ranged.desc, 1, 5, 10, 4), 2, {}, {}),
                          std::runtime_error, HasReason("Error: Invalid range of a wallet descriptor"));
}

BOOST_AUTO_TEST_CASE(desc_spkm_range_not_from_zero)
{
    const RangeTestDescriptor d{"wpkh(" + EncodeExtPubKey(RangeTestKey().Neuter()) + "/*)"};
    const auto check{[&](const DescriptorScriptPubKeyMan& spkm) {
        // Items 5 to 9 and no other: before the start nothing is this descriptor's
        BOOST_CHECK_EQUAL(spkm.GetEndRange(), 10);
        BOOST_CHECK_EQUAL(spkm.GetScriptPubKeys().size(), 5U);
        for (int i{0}; i < 12; ++i) BOOST_CHECK_EQUAL(spkm.IsMine(d.ScriptAt(i)), i >= 5 && i < 10);
        LOCK(spkm.cs_desc_man);
        const WalletDescriptor w_desc{spkm.GetWalletDescriptor()};
        BOOST_CHECK_EQUAL(w_desc.GetStart(), 5);
        BOOST_CHECK_EQUAL(w_desc.GetNext(), 6);
        BOOST_CHECK_EQUAL(w_desc.GetEnd(), 10);
    }};

    CWallet keystore(m_node.chain.get(), "", CreateMockableWalletDatabase());
    keystore.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    keystore.m_keypool_size = 4;
    WalletDescriptor w_desc(d.desc, 1, /*range_start=*/5, /*range_end=*/8, /*next_index=*/6);
    DescriptorScriptPubKeyMan* spkm;
    {
        LOCK(keystore.cs_wallet);
        auto added{keystore.AddWalletDescriptor(w_desc, d.keys, "", /*internal=*/false)};
        BOOST_REQUIRE(added);
        spkm = &added->get();
    }
    check(*spkm); // the end is the next item and the four of the pool
    BOOST_CHECK(spkm->TopUp());
    check(*spkm);

    // The same when the descriptor is read again
    CWallet reloaded(m_node.chain.get(), "", CreateMockableWalletDatabase());
    reloaded.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    WalletDescriptor stored{WITH_LOCK(spkm->cs_desc_man, return spkm->GetWalletDescriptor())};
    const auto loaded{DescriptorScriptPubKeyMan::LoadFromStorage(reloaded, spkm->GetID(), stored, /*keypool_size=*/4, {}, {})};
    check(*loaded);
    BOOST_CHECK(loaded->TopUp());
    check(*loaded);
    // and the pool goes on from there
    BOOST_REQUIRE(loaded->GetNewDestination(OutputType::BECH32));
    BOOST_CHECK(loaded->TopUp());
    BOOST_CHECK_EQUAL(loaded->GetEndRange(), 11);
    BOOST_CHECK_EQUAL(loaded->GetScriptPubKeys().size(), 6U);
    BOOST_CHECK(!loaded->IsMine(d.ScriptAt(4)));
    BOOST_CHECK(loaded->IsMine(d.ScriptAt(10)));
}

BOOST_AUTO_TEST_CASE(desc_spkm_topup_stops_where_keys_end)
{
    // Children with hardened steps: without the private key there are the items of the cache
    // and no more. The cache has six, the record of the descriptor says three.
    const CExtKey extkey{RangeTestKey()};
    const RangeTestDescriptor with_key{"wpkh(" + EncodeExtKey(extkey) + "/*h)"};
    const RangeTestDescriptor without_key{"wpkh(" + EncodeExtPubKey(extkey.Neuter()) + "/*h)"};

    CWallet source(m_node.chain.get(), "", CreateMockableWalletDatabase());
    source.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    source.m_keypool_size = 6;
    DescriptorCache cache;
    {
        LOCK(source.cs_wallet);
        WalletDescriptor w_desc(with_key.desc, 1, 0, 0, 0);
        auto added{source.AddWalletDescriptor(w_desc, with_key.keys, "", /*internal=*/false)};
        BOOST_REQUIRE(added);
        LOCK(added->get().cs_desc_man);
        BOOST_REQUIRE_EQUAL(added->get().GetWalletDescriptor().GetEnd(), 6);
        cache = added->get().GetWalletDescriptor().cache;
    }

    CWallet keystore(m_node.chain.get(), "", CreateMockableWalletDatabase());
    keystore.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    WalletDescriptor w_desc(without_key.desc, 1, /*range_start=*/0, /*range_end=*/3, /*next_index=*/1);
    w_desc.cache = cache;
    const uint256 id{uint256::ONE};
    const auto spkm{DescriptorScriptPubKeyMan::LoadFromStorage(keystore, id, w_desc, /*keypool_size=*/10, {}, {})};
    const auto check{[&](int32_t end) {
        BOOST_CHECK_EQUAL(spkm->GetEndRange(), end);
        BOOST_CHECK_EQUAL(spkm->GetScriptPubKeys().size(), size_t(end));
        for (int i{0}; i < 6; ++i) BOOST_CHECK_EQUAL(spkm->IsMine(with_key.ScriptAt(i)), i < end);
        BOOST_CHECK_EQUAL(WITH_LOCK(spkm->cs_desc_man, return spkm->GetWalletDescriptor().GetEnd()), end);
    }};
    check(3);

    // The pool cannot be filled to its ten items. What the cache has is taken, the range ends
    // there, and that is what the wallet file gets.
    BOOST_CHECK(!spkm->TopUp());
    check(6);
    DescriptorRecord record;
    BOOST_REQUIRE(keystore.GetDatabase().MakeBatch()->Read(std::make_pair(DBKeys::WALLETDESCRIPTOR, id), record));
    BOOST_CHECK_EQUAL(record.range_start, 0);
    BOOST_CHECK_EQUAL(record.next_index, 1);
    BOOST_CHECK_EQUAL(record.range_end, 6);
    BOOST_CHECK(!spkm->TopUp());
    check(6);

    // Five addresses are left, and no sixth
    for (int i{1}; i < 6; ++i) {
        const auto dest{spkm->GetNewDestination(OutputType::BECH32)};
        BOOST_REQUIRE(dest);
        BOOST_CHECK(GetScriptForDestination(*dest) == with_key.ScriptAt(i));
    }
    BOOST_CHECK(!spkm->GetNewDestination(OutputType::BECH32));
    BOOST_CHECK_EQUAL(WITH_LOCK(spkm->cs_desc_man, return spkm->GetWalletDescriptor().GetNext()), 6);
    check(6);
}

BOOST_AUTO_TEST_CASE(desc_spkm_no_address_past_the_end)
{
    // A descriptor that can expand any item from its cache, with a pool that adds nothing (a
    // wallet has a pool of one at least): the address after the last of the range is not given.
    const RangeTestDescriptor d{"wpkh(" + EncodeExtPubKey(RangeTestKey().Neuter()) + "/*)"};
    CWallet source(m_node.chain.get(), "", CreateMockableWalletDatabase());
    source.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    source.m_keypool_size = 2;
    std::optional<WalletDescriptor> stored;
    uint256 id;
    {
        LOCK(source.cs_wallet);
        WalletDescriptor w_desc(d.desc, 1, 0, 0, 0);
        auto added{source.AddWalletDescriptor(w_desc, d.keys, "", /*internal=*/false)};
        BOOST_REQUIRE(added);
        id = added->get().GetID();
        stored.emplace(WITH_LOCK(added->get().cs_desc_man, return added->get().GetWalletDescriptor()));
    }
    BOOST_REQUIRE_EQUAL(stored->GetEnd(), 2);

    CWallet keystore(m_node.chain.get(), "", CreateMockableWalletDatabase());
    keystore.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    const auto spkm{DescriptorScriptPubKeyMan::LoadFromStorage(keystore, id, *stored, /*keypool_size=*/0, {}, {})};
    BOOST_REQUIRE(spkm->GetNewDestination(OutputType::BECH32));
    BOOST_REQUIRE(spkm->GetNewDestination(OutputType::BECH32));
    const auto third{spkm->GetNewDestination(OutputType::BECH32)};
    BOOST_REQUIRE(!third);
    BOOST_CHECK_EQUAL(util::ErrorString(third).original, "Error: Keypool ran out, please call keypoolrefill first");
    LOCK(spkm->cs_desc_man);
    BOOST_CHECK_EQUAL(spkm->GetWalletDescriptor().GetNext(), 2);
    BOOST_CHECK_EQUAL(spkm->GetWalletDescriptor().GetEnd(), 2);
    BOOST_CHECK(spkm->GetWalletDescriptor().HasValidRange());
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace wallet
