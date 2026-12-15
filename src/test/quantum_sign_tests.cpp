// Copyright (c) 2026-present The Bells Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <coins.h>
#include <common/types.h>
#include <crypto/sha256.h>
#include <hash.h>
#include <key.h>
#include <policy/policy.h>
#include <pq/pq_api.h>
#include <pq/pq_key.h>
#include <pq/pqhd_keygen.h>
#include <pq/pqhd_params.h>
#include <primitives/transaction.h>
#include <psbt.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <script/solver.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <util/translation.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace {

using Bytes = std::vector<unsigned char>;

#define CHECK_RESULT(result, expected) BOOST_CHECK_EQUAL(ScriptErrorString(result), ScriptErrorString(expected))

/** A key of one of the seven kinds that a PQ script knows, with its secret. */
struct SignKey {
    std::string name;
    Bytes pubkey; //!< As it stands in the script
    std::optional<QuantumKey> pq;
    CKey ec;

    void AddTo(FlatSigningProvider& provider) const
    {
        if (pq) {
            provider.quantum_keys.emplace(pq->GetPubKey().GetID(), *pq);
        } else {
            provider.keys.emplace(ec.GetPubKey().GetID(), ec);
        }
    }
};

SignKey MakePQKey(pq::SchemeId scheme, unsigned char fill)
{
    std::array<unsigned char, 64> material;
    material.fill(fill);
    SignKey key;
    key.pq = QuantumKey::FromKeyMaterial(scheme, material);
    BOOST_REQUIRE(key.pq);
    key.name = key.pq->Scheme()->name;
    key.pubkey = key.pq->GetPubKey().Bytes();
    return key;
}

SignKey MakeECKey(unsigned char fill, bool schnorr)
{
    SignKey key;
    key.name = schnorr ? "Schnorr" : "ECDSA";
    const Bytes secret(32, fill);
    key.ec.Set(secret.begin(), secret.end(), /*fCompressedIn=*/true);
    BOOST_REQUIRE(key.ec.IsValid());
    const CPubKey pubkey{key.ec.GetPubKey()};
    if (schnorr) {
        const XOnlyPubKey xonly{pubkey};
        key.pubkey.assign(xonly.begin(), xonly.end());
    } else {
        key.pubkey.assign(pubkey.begin(), pubkey.end());
    }
    return key;
}

struct QuantumSignSetup : public BasicTestingSetup {
    std::vector<SignKey> keys;

    QuantumSignSetup()
    {
        unsigned char fill{0x31};
        for (const pq::SchemeInfo* info : pq::kKnownSchemes) keys.push_back(MakePQKey(info->id, fill++));
        keys.push_back(MakeECKey(0x11, /*schnorr=*/false));
        keys.push_back(MakeECKey(0x22, /*schnorr=*/true));
    }

    const SignKey& Falcon512() const { return keys[0]; }
    const SignKey& MLDSA44() const { return keys[2]; }
    const SignKey& EC() const { return keys[5]; }
    const SignKey& Schnorr() const { return keys[6]; }
};

CScript SingleKeyScript(const SignKey& key) { return CScript() << key.pubkey << OP_CHECKSIG; }

CScript AllOfScript(const std::vector<const SignKey*>& keys)
{
    CScript script;
    for (size_t i = 0; i < keys.size(); ++i) script << keys[i]->pubkey << (i + 1 == keys.size() ? OP_CHECKSIG : OP_CHECKSIGVERIFY);
    return script;
}

CScript MultisigScript(int required, const std::vector<const SignKey*>& keys)
{
    CScript script;
    script << required;
    for (const SignKey* key : keys) script << key->pubkey;
    script << int(keys.size()) << OP_CHECKMULTISIG;
    return script;
}

CScript OutputScript(const CScript& script)
{
    uint256 hash;
    CSHA256().Write(script.data(), script.size()).Finalize(hash.begin());
    return CScript() << OP_2 << ToByteVector(hash);
}

/** A transaction with two inputs. Input 1 spends the PQ output of the script; input 0 spends something else. */
struct Spend {
    //! The input the tests sign. Not "IN": that is a macro of the Windows headers.
    static constexpr unsigned int SPEND_INPUT{1};
    CScript script;
    CMutableTransaction tx;
    std::vector<CTxOut> spent;
    std::map<COutPoint, Coin> coins;

    explicit Spend(const CScript& script_in) : script{script_in}
    {
        tx.version = 2;
        tx.nLockTime = 77;
        tx.vin.resize(2);
        tx.vin[0].prevout = COutPoint{Txid::FromUint256(uint256{0x44}), 0};
        tx.vin[1].prevout = COutPoint{Txid::FromUint256(uint256{0x55}), 3};
        tx.vin[1].nSequence = 0xfffffffd;
        tx.vout.resize(2);
        tx.vout[0] = CTxOut{CAmount{7'000'000}, CScript() << OP_1 << Bytes(32, 0x77)};
        tx.vout[1] = CTxOut{CAmount{5'000'000}, CScript() << OP_0 << Bytes(20, 0x88)};
        spent.emplace_back(CAmount{3'000'000}, CScript() << OP_0 << Bytes(20, 0x99));
        spent.emplace_back(CAmount{12'500'000}, OutputScript(script));
        for (size_t i = 0; i < 2; ++i) coins.emplace(tx.vin[i].prevout, Coin{spent[i], /*nHeightIn=*/10, /*fCoinBaseIn=*/false});
    }

    FlatSigningProvider Provider(const std::vector<const SignKey*>& keys, bool with_script = true) const
    {
        FlatSigningProvider provider;
        if (with_script) provider.scripts.emplace(CScriptID{script}, script);
        for (const SignKey* key : keys) key->AddTo(provider);
        return provider;
    }

    /** One call of ProduceSignature for the PQ input, as the wallet makes it. */
    bool Sign(const SigningProvider& provider, int hash_type = SIGHASH_DEFAULT, SignatureData* sigdata_out = nullptr)
    {
        PrecomputedTransactionData txdata;
        txdata.Init(tx, std::vector<CTxOut>{spent}, /*force=*/true);
        const MutableTransactionSignatureCreator creator{tx, SPEND_INPUT, spent[SPEND_INPUT].nValue, &txdata, SignOptions{.sighash_type = hash_type}};
        SignatureData sigdata{DataFromTransaction(tx, SPEND_INPUT, spent[SPEND_INPUT], &txdata)};
        const bool complete{ProduceSignature(provider, creator, spent[SPEND_INPUT].scriptPubKey, sigdata)};
        BOOST_CHECK_EQUAL(complete, sigdata.complete);
        UpdateInput(tx.vin[SPEND_INPUT], sigdata);
        if (sigdata_out) *sigdata_out = sigdata;
        return complete;
    }

    /** SignTransaction, as the RPCs call it. True if the PQ input has no error. */
    bool SignAll(const SigningProvider& provider, int hash_type = SIGHASH_DEFAULT, std::string* error = nullptr)
    {
        std::map<int, bilingual_str> errors;
        SignTransaction(tx, &provider, coins, SignOptions{.sighash_type = hash_type}, errors);
        const auto it{errors.find(SPEND_INPUT)};
        if (error) *error = it == errors.end() ? "" : it->second.original;
        return it == errors.end();
    }

    const std::vector<Bytes>& Witness() const { return tx.vin[SPEND_INPUT].scriptWitness.stack; }

    /** The PSBT of the transaction without signatures, with the spent outputs: what an updater hands to the signers. */
    PartiallySignedTransaction MakePSBT() const
    {
        CMutableTransaction unsigned_tx{tx};
        for (CTxIn& in : unsigned_tx.vin) {
            in.scriptSig.clear();
            in.scriptWitness.SetNull();
        }
        PartiallySignedTransaction psbt{unsigned_tx};
        for (size_t i = 0; i < spent.size(); ++i) psbt.inputs[i].witness_utxo = spent[i];
        return psbt;
    }

    /** The final witness of the PQ input of a PSBT passes the script check of a block. */
    ScriptError VerifyFinal(const PartiallySignedTransaction& psbt)
    {
        tx.vin[SPEND_INPUT].scriptWitness = psbt.inputs[SPEND_INPUT].final_script_witness;
        return Verify();
    }

    /** The script check of a block, with the relay rules. */
    ScriptError Verify() const
    {
        PrecomputedTransactionData txdata;
        txdata.Init(tx, std::vector<CTxOut>{spent});
        const CTransaction ctx{tx};
        ScriptError error{SCRIPT_ERR_UNKNOWN_ERROR};
        const TransactionSignatureChecker checker{&ctx, SPEND_INPUT, spent[SPEND_INPUT].nValue, txdata, MissingDataBehavior::FAIL};
        VerifyScript(ctx.vin[SPEND_INPUT].scriptSig, spent[SPEND_INPUT].scriptPubKey, &ctx.vin[SPEND_INPUT].scriptWitness, STANDARD_SCRIPT_VERIFY_FLAGS, checker, &error);
        return error;
    }
};

/** A signer with the keys of the provider works on the PQ input of a PSBT. */
util::Expected<void, common::PSBTError> SignPSBT(PartiallySignedTransaction& psbt, const SigningProvider& provider, bool finalize, std::optional<int> hash_type = std::nullopt, SignatureData* out = nullptr)
{
    const auto txdata{PrecomputePSBTData(psbt)};
    BOOST_REQUIRE(txdata);
    return SignPSBTInput(provider, psbt, Spend::SPEND_INPUT, &*txdata, {.sighash_type = hash_type, .finalize = finalize}, out);
}

/** The finalizer: no key and no script of its own, as FinalizePSBT does it for each input. */
bool FinalizeInput(PartiallySignedTransaction& psbt)
{
    return SignPSBT(psbt, DUMMY_SIGNING_PROVIDER, /*finalize=*/true, psbt.inputs[Spend::SPEND_INPUT].sighash_type).has_value();
}

/** A PSBT after it was written and read. */
PartiallySignedTransaction RoundTrip(const PartiallySignedTransaction& psbt)
{
    DataStream stream;
    stream << psbt;
    auto read{DecodeRawPSBT(MakeByteSpan(stream))};
    BOOST_REQUIRE(read);
    return *read;
}

/** The signatures for the keys of the PQ script that the PQ input of a PSBT carries. */
std::map<Bytes, Bytes> QuantumSigs(const PartiallySignedTransaction& psbt)
{
    std::map<Bytes, Bytes> sigs;
    for (const PSBTProprietary& entry : psbt.inputs[Spend::SPEND_INPUT].m_proprietary) {
        if (const auto sig{bells_psbt::DecodeQuantumSig(entry)}) sigs.emplace(sig->first, sig->second);
    }
    return sigs;
}

std::set<Bytes> KeysOf(const std::map<Bytes, Bytes>& sigs)
{
    std::set<Bytes> keys;
    for (const auto& [key, _] : sigs) keys.insert(key);
    return keys;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(quantum_sign_tests, QuantumSignSetup)

// One key of every kind, with every hash type.
BOOST_AUTO_TEST_CASE(single_key_of_every_kind)
{
    BOOST_REQUIRE_EQUAL(keys.size(), 7U);
    for (const SignKey& key : keys) {
        BOOST_TEST_CONTEXT(key.name) {
            const CScript script{SingleKeyScript(key)};
            const Bytes script_bytes{script.begin(), script.end()};
            {
                Spend spend{script};
                SignatureData sigdata;
                BOOST_CHECK(spend.Sign(spend.Provider({&key}), SIGHASH_DEFAULT, &sigdata));
                BOOST_REQUIRE_EQUAL(spend.Witness().size(), 2U);
                BOOST_CHECK(spend.Witness()[1] == script_bytes);
                // Without a choice the hash type is ALL, and the byte is there.
                BOOST_CHECK_EQUAL(spend.Witness()[0].back(), SIGHASH_ALL);
                BOOST_CHECK(spend.tx.vin[Spend::SPEND_INPUT].scriptSig.empty());
                CHECK_RESULT(spend.Verify(), SCRIPT_ERR_OK);
                BOOST_CHECK(sigdata.witness);
                BOOST_CHECK(sigdata.witness_script == script);
                BOOST_REQUIRE_EQUAL(sigdata.quantum_signatures.count(key.pubkey), 1U);
                BOOST_CHECK(sigdata.quantum_signatures.at(key.pubkey) == spend.Witness()[0]);
            }
            for (const int hash_type : {0x01, 0x02, 0x03, 0x81, 0x82, 0x83}) {
                Spend spend{script};
                BOOST_CHECK(spend.Sign(spend.Provider({&key}), hash_type));
                BOOST_REQUIRE_EQUAL(spend.Witness().size(), 2U);
                BOOST_CHECK_EQUAL(spend.Witness()[0].back(), hash_type);
                CHECK_RESULT(spend.Verify(), SCRIPT_ERR_OK);
            }
            {
                // The same through SignTransaction.
                Spend spend{script};
                BOOST_CHECK(spend.SignAll(spend.Provider({&key})));
                CHECK_RESULT(spend.Verify(), SCRIPT_ERR_OK);
            }
            {
                // The script is known, the key is not: nothing is written.
                Spend spend{script};
                SignatureData sigdata;
                BOOST_CHECK(!spend.Sign(spend.Provider({}), SIGHASH_DEFAULT, &sigdata));
                BOOST_CHECK(spend.Witness().empty());
                BOOST_CHECK(sigdata.witness_script == script);
                std::string error;
                BOOST_CHECK(!spend.SignAll(spend.Provider({}), SIGHASH_DEFAULT, &error));
                BOOST_CHECK_EQUAL(error, "Witness program was passed an empty witness");
            }
            {
                // The key is known, the script is not.
                Spend spend{script};
                SignatureData sigdata;
                BOOST_CHECK(!spend.Sign(spend.Provider({&key}, /*with_script=*/false), SIGHASH_DEFAULT, &sigdata));
                BOOST_CHECK(spend.Witness().empty());
                BOOST_CHECK(sigdata.missing_witness_script == uint256{std::span{spend.spent[Spend::SPEND_INPUT].scriptPubKey}.subspan(2)});
            }
            {
                // A key of the same kind that is not the key of the script does not sign.
                Spend spend{script};
                const SignKey other{key.pq ? MakePQKey(key.pq->Scheme()->id, 0x66) : MakeECKey(0x67, key.pubkey.size() == 32)};
                BOOST_CHECK(!spend.Sign(spend.Provider({&other})));
                BOOST_CHECK(spend.Witness().empty());
            }
        }
    }
}

// Hash types that a PQ script does not know are not signed.
BOOST_AUTO_TEST_CASE(other_hash_types_are_refused)
{
    for (const SignKey* key : {&MLDSA44(), &EC(), &Schnorr()}) {
        for (const int hash_type : {0x04, 0x80, 0x84, 0x41, 0xc1, 0x101}) {
            Spend spend{SingleKeyScript(*key)};
            BOOST_CHECK(!spend.Sign(spend.Provider({key}), hash_type));
            BOOST_CHECK(spend.Witness().empty());
        }
    }
}

// The signature hash covers every spent output. Without them nothing is signed.
BOOST_AUTO_TEST_CASE(needs_the_spent_outputs)
{
    for (const SignKey* key : {&Falcon512(), &EC(), &Schnorr()}) {
        const CScript script{SingleKeyScript(*key)};
        Spend spend{script};
        const FlatSigningProvider provider{spend.Provider({key})};
        const CTxOut& out{spend.spent[Spend::SPEND_INPUT]};
        {
            // No precomputed data.
            const MutableTransactionSignatureCreator creator{spend.tx, Spend::SPEND_INPUT, out.nValue, SignOptions{}};
            SignatureData sigdata;
            BOOST_CHECK(!ProduceSignature(provider, creator, out.scriptPubKey, sigdata));
            Bytes sig;
            BOOST_CHECK(!creator.CreateQuantumSig(provider, sig, key->pubkey, script));
            BOOST_CHECK(sig.empty());
        }
        {
            // Precomputed data without spent outputs.
            PrecomputedTransactionData txdata;
            txdata.Init(spend.tx, {}, /*force=*/true);
            const MutableTransactionSignatureCreator creator{spend.tx, Spend::SPEND_INPUT, out.nValue, &txdata, SignOptions{}};
            SignatureData sigdata;
            BOOST_CHECK(!ProduceSignature(provider, creator, out.scriptPubKey, sigdata));
        }
        {
            // SignTransaction without the coin of the other input.
            Spend missing{script};
            missing.coins.erase(missing.tx.vin[0].prevout);
            std::string error;
            BOOST_CHECK(!missing.SignAll(provider, SIGHASH_DEFAULT, &error));
            BOOST_CHECK(missing.Witness().empty());
        }
        // With everything it signs.
        BOOST_CHECK(spend.SignAll(provider));
        CHECK_RESULT(spend.Verify(), SCRIPT_ERR_OK);
    }
}

// An elliptic-curve key and a PQ key that both sign: the combined address form.
BOOST_AUTO_TEST_CASE(all_of_several_keys)
{
    const CScript script{AllOfScript({&EC(), &MLDSA44()})};
    const Bytes script_bytes{script.begin(), script.end()};
    {
        Spend spend{script};
        BOOST_CHECK(spend.Sign(spend.Provider({&EC(), &MLDSA44()})));
        // The first key of the script takes the last signature of the witness.
        BOOST_REQUIRE_EQUAL(spend.Witness().size(), 3U);
        BOOST_CHECK_EQUAL(spend.Witness()[0].size(), pq::kMLDSA44Info.sig_bytes_max + 1);
        BOOST_CHECK(spend.Witness()[1].size() >= 70 && spend.Witness()[1].size() <= 72);
        BOOST_CHECK(spend.Witness()[2] == script_bytes);
        CHECK_RESULT(spend.Verify(), SCRIPT_ERR_OK);
    }
    for (const bool ec_first : {true, false}) {
        // Two signers, one key each, in both orders, through SignTransaction.
        Spend spend{script};
        const SignKey& first{ec_first ? EC() : MLDSA44()};
        const SignKey& second{ec_first ? MLDSA44() : EC()};
        std::string error;
        BOOST_CHECK(!spend.SignAll(spend.Provider({&first}), SIGHASH_DEFAULT, &error));
        BOOST_CHECK(!error.empty());
        // What the first signer made is in the witness, with an empty item for the other key.
        BOOST_REQUIRE_EQUAL(spend.Witness().size(), 3U);
        BOOST_CHECK_EQUAL(spend.Witness()[0].empty(), ec_first);
        BOOST_CHECK_EQUAL(spend.Witness()[1].empty(), !ec_first);
        BOOST_CHECK(spend.Verify() != SCRIPT_ERR_OK);
        const std::vector<Bytes> partial{spend.Witness()};

        // A signer without a key of the script changes nothing.
        BOOST_CHECK(!spend.SignAll(spend.Provider({&Falcon512()})));
        BOOST_CHECK(spend.Witness() == partial);

        // The second signer does not know the key of the first.
        BOOST_CHECK(spend.SignAll(spend.Provider({&second})));
        BOOST_REQUIRE_EQUAL(spend.Witness().size(), 3U);
        BOOST_CHECK(spend.Witness()[ec_first ? 1 : 0] == partial[ec_first ? 1 : 0]);
        CHECK_RESULT(spend.Verify(), SCRIPT_ERR_OK);

        // A complete input is left as it is, also by a signer without any key or script.
        const std::vector<Bytes> complete{spend.Witness()};
        BOOST_CHECK(spend.SignAll(FlatSigningProvider{}));
        BOOST_CHECK(spend.Witness() == complete);
        BOOST_CHECK(spend.Sign(FlatSigningProvider{}));
        BOOST_CHECK(spend.Witness() == complete);
    }
    {
        // Three keys of three kinds.
        Spend spend{AllOfScript({&Schnorr(), &Falcon512(), &EC()})};
        BOOST_CHECK(spend.Sign(spend.Provider({&EC(), &Falcon512(), &Schnorr()})));
        BOOST_REQUIRE_EQUAL(spend.Witness().size(), 4U);
        BOOST_CHECK_EQUAL(spend.Witness()[2].size(), 65U); // Schnorr, the first key
        CHECK_RESULT(spend.Verify(), SCRIPT_ERR_OK);
    }
    {
        // A signature made for another transaction is not taken over.
        Spend first{script};
        BOOST_CHECK(!first.SignAll(first.Provider({&EC()})));
        Spend second{script};
        second.tx.nLockTime = 78;
        second.tx.vin[Spend::SPEND_INPUT].scriptWitness = first.tx.vin[Spend::SPEND_INPUT].scriptWitness;
        BOOST_CHECK(!second.SignAll(second.Provider({&MLDSA44()})));
        BOOST_CHECK(second.Verify() != SCRIPT_ERR_OK);
        // The witness now holds the new signature only.
        BOOST_REQUIRE_EQUAL(second.Witness().size(), 3U);
        BOOST_CHECK(!second.Witness()[0].empty());
        BOOST_CHECK(second.Witness()[1].empty());
    }
}

BOOST_AUTO_TEST_CASE(multisig)
{
    const std::vector<const SignKey*> script_keys{&Falcon512(), &EC(), &MLDSA44()};
    const CScript script{MultisigScript(2, script_keys)};
    const Bytes script_bytes{script.begin(), script.end()};
    {
        // All keys known: the first two sign.
        Spend spend{script};
        SignatureData sigdata;
        BOOST_CHECK(spend.Sign(spend.Provider(script_keys), SIGHASH_DEFAULT, &sigdata));
        BOOST_REQUIRE_EQUAL(spend.Witness().size(), 4U);
        BOOST_CHECK(spend.Witness()[0].empty());
        BOOST_CHECK(spend.Witness()[1].size() > 600); // Falcon-512
        BOOST_CHECK(spend.Witness()[2].size() <= 72); // ECDSA
        BOOST_CHECK(spend.Witness()[3] == script_bytes);
        CHECK_RESULT(spend.Verify(), SCRIPT_ERR_OK);
        // A signature of every key was made, for a later exchange between signers.
        BOOST_CHECK_EQUAL(sigdata.quantum_signatures.size(), 3U);
    }
    for (const auto& [a, b] : std::vector<std::pair<int, int>>{{0, 1}, {0, 2}, {1, 2}, {1, 0}, {2, 0}, {2, 1}}) {
        // Two signers with one key each, in every order.
        BOOST_TEST_CONTEXT("signers " << a << " and " << b) {
            Spend spend{script};
            BOOST_CHECK(!spend.SignAll(spend.Provider({script_keys[a]})));
            BOOST_REQUIRE_EQUAL(spend.Witness().size(), 4U);
            BOOST_CHECK(spend.Witness()[0].empty());
            BOOST_CHECK(!spend.Witness()[1].empty());
            BOOST_CHECK(spend.Witness()[2].empty());
            BOOST_CHECK(spend.Verify() != SCRIPT_ERR_OK);
            BOOST_CHECK(spend.SignAll(spend.Provider({script_keys[b]})));
            BOOST_REQUIRE_EQUAL(spend.Witness().size(), 4U);
            CHECK_RESULT(spend.Verify(), SCRIPT_ERR_OK);
        }
    }
    {
        // One signer of two: not complete, also after a second run of the same signer.
        Spend spend{script};
        BOOST_CHECK(!spend.SignAll(spend.Provider({&EC()})));
        const std::vector<Bytes> partial{spend.Witness()};
        BOOST_CHECK(!spend.SignAll(spend.Provider({&EC()})));
        BOOST_CHECK(spend.Witness() == partial);
    }
    {
        // The signatures of two signers, put together as PSBT will do it.
        Spend first{script}, second{script}, combined{script};
        SignatureData data_first, data_second;
        BOOST_CHECK(!first.Sign(first.Provider({&MLDSA44()}), SIGHASH_DEFAULT, &data_first));
        BOOST_CHECK(!second.Sign(second.Provider({&Falcon512()}), SIGHASH_DEFAULT, &data_second));
        BOOST_CHECK_EQUAL(data_first.quantum_signatures.size(), 1U);
        BOOST_CHECK_EQUAL(data_second.quantum_signatures.size(), 1U);
        SignatureData merged;
        merged.MergeSignatureData(data_first);
        merged.MergeSignatureData(data_second);
        BOOST_CHECK_EQUAL(merged.quantum_signatures.size(), 2U);
        BOOST_CHECK(merged.witness_script == script);
        merged.scriptWitness.stack.clear();
        // No key and no script from the key store: everything comes from the merged data.
        PrecomputedTransactionData txdata;
        txdata.Init(combined.tx, std::vector<CTxOut>{combined.spent}, /*force=*/true);
        const MutableTransactionSignatureCreator creator{combined.tx, Spend::SPEND_INPUT, combined.spent[Spend::SPEND_INPUT].nValue, &txdata, SignOptions{}};
        BOOST_CHECK(ProduceSignature(FlatSigningProvider{}, creator, combined.spent[Spend::SPEND_INPUT].scriptPubKey, merged));
        UpdateInput(combined.tx.vin[Spend::SPEND_INPUT], merged);
        BOOST_REQUIRE_EQUAL(combined.Witness().size(), 4U);
        CHECK_RESULT(combined.Verify(), SCRIPT_ERR_OK);
    }
    {
        // 3 of 3 and 1 of 3.
        Spend all{MultisigScript(3, script_keys)};
        BOOST_CHECK(!all.Sign(all.Provider({&Falcon512(), &MLDSA44()})));
        BOOST_CHECK(all.Sign(all.Provider({&EC()})));
        BOOST_REQUIRE_EQUAL(all.Witness().size(), 5U);
        CHECK_RESULT(all.Verify(), SCRIPT_ERR_OK);
        Spend one{MultisigScript(1, script_keys)};
        BOOST_CHECK(one.Sign(one.Provider({&MLDSA44()})));
        BOOST_REQUIRE_EQUAL(one.Witness().size(), 3U);
        CHECK_RESULT(one.Verify(), SCRIPT_ERR_OK);
    }
}

// A version 2 program inside P2SH is not the PQ output type, and is not signed.
BOOST_AUTO_TEST_CASE(not_inside_p2sh)
{
    const CScript script{SingleKeyScript(MLDSA44())};
    Spend spend{script};
    const CScript program{OutputScript(script)};
    spend.spent[Spend::SPEND_INPUT].scriptPubKey = GetScriptForDestination(ScriptHash{program});
    spend.coins.at(spend.tx.vin[Spend::SPEND_INPUT].prevout).out = spend.spent[Spend::SPEND_INPUT];
    FlatSigningProvider provider{spend.Provider({&MLDSA44()})};
    provider.scripts.emplace(CScriptID{program}, program);
    SignatureData sigdata;
    BOOST_CHECK(!spend.Sign(provider, SIGHASH_DEFAULT, &sigdata));
    BOOST_CHECK(spend.Witness().empty());
    BOOST_CHECK(sigdata.quantum_signatures.empty());
    // The input script holds the P2SH script and nothing else, as for any witness program without rules.
    BOOST_CHECK(spend.tx.vin[Spend::SPEND_INPUT].scriptSig == (CScript() << Bytes(program.begin(), program.end())));
    {
        Spend unknown{script};
        const CScript v3_program{CScript() << OP_3 << Bytes(32, 0x42)};
        unknown.spent[Spend::SPEND_INPUT].scriptPubKey = GetScriptForDestination(ScriptHash{v3_program});
        FlatSigningProvider v3_provider;
        v3_provider.scripts.emplace(CScriptID{v3_program}, v3_program);
        BOOST_CHECK(!unknown.Sign(v3_provider));
        BOOST_CHECK(unknown.tx.vin[Spend::SPEND_INPUT].scriptSig == (CScript() << Bytes(v3_program.begin(), v3_program.end())));

        // A witness that was there is treated the same way for both programs.
        unknown.tx.vin[Spend::SPEND_INPUT].scriptWitness.stack = {Bytes{0x01}};
        spend.tx.vin[Spend::SPEND_INPUT].scriptWitness.stack = {Bytes{0x01}};
        BOOST_CHECK(!unknown.Sign(v3_provider));
        BOOST_CHECK(!spend.Sign(provider));
        BOOST_CHECK(unknown.Witness().empty());
        BOOST_CHECK(spend.Witness().empty());
    }
    BOOST_CHECK(!spend.SignAll(provider));
    BOOST_CHECK(spend.Witness().empty());
}

// The forms of a PQ script that are recognised.
BOOST_AUTO_TEST_CASE(script_forms)
{
    const auto type{[](const CScript& script) { return SolveQuantumScript(script).type; }};
    using enum QuantumScriptType;
    const Bytes ec{EC().pubkey}, pq_key{MLDSA44().pubkey}, xonly{Schnorr().pubkey};

    for (const SignKey& key : keys) {
        const QuantumScriptTemplate tmpl{SolveQuantumScript(SingleKeyScript(key))};
        BOOST_CHECK(tmpl.type == ALL_OF);
        BOOST_CHECK_EQUAL(tmpl.required, 1U);
        BOOST_REQUIRE_EQUAL(tmpl.keys.size(), 1U);
        BOOST_CHECK(tmpl.keys[0] == key.pubkey);
    }
    {
        const QuantumScriptTemplate tmpl{SolveQuantumScript(AllOfScript({&EC(), &MLDSA44(), &Schnorr()}))};
        BOOST_CHECK(tmpl.type == ALL_OF);
        BOOST_CHECK_EQUAL(tmpl.required, 3U);
        BOOST_CHECK((tmpl.keys == std::vector<Bytes>{ec, pq_key, xonly}));
    }
    {
        const QuantumScriptTemplate tmpl{SolveQuantumScript(MultisigScript(2, {&Schnorr(), &MLDSA44(), &EC()}))};
        BOOST_CHECK(tmpl.type == MULTISIG);
        BOOST_CHECK_EQUAL(tmpl.required, 2U);
        BOOST_CHECK((tmpl.keys == std::vector<Bytes>{xonly, pq_key, ec}));
    }
    // 20 keys, not 21.
    std::vector<const SignKey*> twenty(20, &EC());
    BOOST_CHECK(type(AllOfScript(twenty)) == ALL_OF);
    BOOST_CHECK(type(MultisigScript(20, twenty)) == MULTISIG);
    BOOST_CHECK(type(MultisigScript(1, twenty)) == MULTISIG);
    std::vector<const SignKey*> twenty_one(21, &EC());
    BOOST_CHECK(type(AllOfScript(twenty_one)) == NONSTANDARD);
    BOOST_CHECK(type(MultisigScript(1, twenty_one)) == NONSTANDARD);

    // Not recognised.
    BOOST_CHECK(type(CScript{}) == NONSTANDARD);
    BOOST_CHECK(type(CScript() << OP_TRUE) == NONSTANDARD);
    BOOST_CHECK(type(CScript() << ec) == NONSTANDARD);
    BOOST_CHECK(type(CScript() << ec << OP_CHECKSIGVERIFY) == NONSTANDARD);
    BOOST_CHECK(type(CScript() << ec << OP_CHECKSIG << OP_CHECKSIG) == NONSTANDARD);
    BOOST_CHECK(type(CScript() << ec << OP_CHECKSIG << OP_NOP) == NONSTANDARD);
    BOOST_CHECK(type(CScript() << ec << OP_CHECKSIGVERIFY << OP_CHECKSIG) == NONSTANDARD);
    BOOST_CHECK(type(CScript() << ec << OP_CHECKSIGVERIFY << OP_TRUE) == NONSTANDARD);
    BOOST_CHECK(type(CScript() << ec << OP_CHECKSIGVERIFY << pq_key) == NONSTANDARD);
    BOOST_CHECK(type(CScript() << ec << OP_CHECKMULTISIG) == NONSTANDARD);
    // Another opcode than OP_CHECKSIGVERIFY between two keys.
    for (const opcodetype between : {OP_DROP, OP_NOP, OP_CHECKMULTISIG, OP_CHECKSIGADD, OP_VERIFY, OP_EQUALVERIFY}) {
        BOOST_CHECK(type(CScript() << ec << between << pq_key << OP_CHECKSIG) == NONSTANDARD);
        BOOST_CHECK(type(CScript() << ec << OP_CHECKSIGVERIFY << xonly << between << pq_key << OP_CHECKSIG) == NONSTANDARD);
    }
    BOOST_CHECK(type(CScript() << ec << OP_CHECKSIG << pq_key << OP_CHECKSIG) == NONSTANDARD);
    BOOST_CHECK(type(CScript() << OP_DUP << ec << OP_CHECKSIG) == NONSTANDARD);
    // Keys of a form that is reserved or forbidden.
    for (const Bytes& bad : {Bytes(34, 0x02), Bytes(31, 0x02), Bytes(65, 0x04), Bytes(33, 0x04), Bytes(pq_key.begin(), pq_key.end() - 1), Bytes(20, 0x0c)}) {
        BOOST_CHECK(type(CScript() << bad << OP_CHECKSIG) == NONSTANDARD);
        BOOST_CHECK(type(CScript() << ec << OP_CHECKSIGVERIFY << bad << OP_CHECKSIG) == NONSTANDARD);
        BOOST_CHECK(type(CScript() << OP_1 << ec << bad << OP_2 << OP_CHECKMULTISIG) == NONSTANDARD);
    }
    // A key that is not pushed in the shortest way.
    {
        CScript script;
        script << OP_PUSHDATA1;
        script.push_back(33);
        script.insert(script.end(), ec.begin(), ec.end());
        script << OP_CHECKSIG;
        BOOST_CHECK(type(script) == NONSTANDARD);
    }
    // Multisig with wrong numbers.
    BOOST_CHECK(type(CScript() << OP_0 << ec << OP_1 << OP_CHECKMULTISIG) == NONSTANDARD);
    BOOST_CHECK(type(CScript() << OP_2 << ec << OP_1 << OP_CHECKMULTISIG) == NONSTANDARD);
    BOOST_CHECK(type(CScript() << OP_1 << ec << OP_2 << OP_CHECKMULTISIG) == NONSTANDARD);
    BOOST_CHECK(type(CScript() << OP_1 << ec << pq_key << OP_1 << OP_CHECKMULTISIG) == NONSTANDARD);
    BOOST_CHECK(type(CScript() << OP_1 << OP_0 << OP_CHECKMULTISIG) == NONSTANDARD);
    BOOST_CHECK(type(CScript() << OP_1 << ec << OP_1) == NONSTANDARD);
    BOOST_CHECK(type(CScript() << OP_1 << ec) == NONSTANDARD);
    BOOST_CHECK(type(CScript() << OP_1 << ec << OP_1 << OP_CHECKMULTISIGVERIFY) == NONSTANDARD);
    BOOST_CHECK(type(CScript() << OP_1 << ec << OP_1 << OP_CHECKMULTISIG << OP_NOP) == NONSTANDARD);
    BOOST_CHECK(type(CScript() << OP_1 << ec << OP_1 << OP_CHECKMULTISIG) == MULTISIG);

    // A script that is not recognised is not signed, even with its key.
    Spend spend{CScript() << OP_DUP << OP_DROP << ec << OP_CHECKSIG};
    BOOST_CHECK(!spend.Sign(spend.Provider({&EC()})));
    BOOST_CHECK(spend.Witness().empty());
}

// The signer that only gives sizes, for fee estimates.
BOOST_AUTO_TEST_CASE(size_estimate)
{
    for (const SignKey& key : keys) {
        BOOST_TEST_CONTEXT(key.name) {
            const CScript script{SingleKeyScript(key)};
            Spend spend{script};
            const FlatSigningProvider provider{spend.Provider({})}; // no secret key
            SignatureData low, high;
            BOOST_CHECK(ProduceSignature(provider, DUMMY_SIGNATURE_CREATOR, spend.spent[Spend::SPEND_INPUT].scriptPubKey, low));
            BOOST_CHECK(ProduceSignature(provider, DUMMY_MAXIMUM_SIGNATURE_CREATOR, spend.spent[Spend::SPEND_INPUT].scriptPubKey, high));
            BOOST_REQUIRE_EQUAL(low.scriptWitness.stack.size(), 2U);
            BOOST_REQUIRE_EQUAL(high.scriptWitness.stack.size(), 2U);
            const size_t low_size{low.scriptWitness.stack[0].size()}, high_size{high.scriptWitness.stack[0].size()};
            if (key.pq) {
                BOOST_CHECK_EQUAL(low_size, key.pq->Scheme()->sig_bytes_sign_max + 1);
                BOOST_CHECK_EQUAL(high_size, key.pq->Scheme()->sig_bytes_max + 1);
            } else if (key.pubkey.size() == 32) {
                BOOST_CHECK_EQUAL(low_size, 65U);
                BOOST_CHECK_EQUAL(high_size, 65U);
            } else {
                BOOST_CHECK_EQUAL(low_size, 71U);
                BOOST_CHECK_EQUAL(high_size, 72U);
            }
            // A real signature is never longer than the estimate.
            for (uint32_t locktime = 0; locktime < 3; ++locktime) {
                Spend real{script};
                real.tx.nLockTime = locktime;
                BOOST_CHECK(real.Sign(real.Provider({&key})));
                BOOST_REQUIRE_EQUAL(real.Witness().size(), 2U);
                BOOST_CHECK(real.Witness()[0].size() <= high_size);
            }
        }
    }
    {
        // 2 of 3: reserve room for the largest pair, even with EC in the middle.
        Spend spend{MultisigScript(2, {&Falcon512(), &EC(), &MLDSA44()})};
        SignatureData sigdata;
        BOOST_CHECK(ProduceSignature(spend.Provider({}), DUMMY_MAXIMUM_SIGNATURE_CREATOR, spend.spent[Spend::SPEND_INPUT].scriptPubKey, sigdata));
        BOOST_REQUIRE_EQUAL(sigdata.scriptWitness.stack.size(), 4U);
        BOOST_CHECK(sigdata.scriptWitness.stack[0].empty());
        BOOST_CHECK_EQUAL(sigdata.scriptWitness.stack[1].size() + sigdata.scriptWitness.stack[2].size(),
                          pq::kFalcon512Info.sig_bytes_max + pq::kMLDSA44Info.sig_bytes_max + 2);
    }
}

// The key type and the key stores.
BOOST_AUTO_TEST_CASE(key_type_and_providers)
{
    for (const pq::SchemeInfo* info : pq::kKnownSchemes) {
        BOOST_TEST_CONTEXT(info->name) {
            std::array<unsigned char, 64> material;
            material.fill(0x5a);
            const auto key{QuantumKey::FromKeyMaterial(info->id, material)};
            BOOST_REQUIRE(key);
            BOOST_CHECK(key->IsValid());
            BOOST_CHECK(key->Scheme() == info);
            const QuantumPubKey& pubkey{key->GetPubKey()};
            BOOST_CHECK(pubkey.IsValid());
            BOOST_CHECK(pubkey.Scheme() == info);
            BOOST_CHECK_EQUAL(pubkey.Bytes().size(), info->pubkey_bytes + 1);
            BOOST_CHECK_EQUAL(pubkey.Bytes()[0], info->prefix);

            // The same key as the key generation of the wallet path gives.
            std::vector<uint8_t> raw;
            pq::SecureKeyBytes secret;
            BOOST_REQUIRE(pq::KeyGenFromSeed(1, info->id, material, raw, secret));
            BOOST_CHECK(std::equal(raw.begin(), raw.end(), pubkey.Bytes().begin() + 1, pubkey.Bytes().end()));
            BOOST_CHECK(secret == key->Secret());

            // The identifier is the SHA256 of the key with its prefix.
            uint256 hash;
            CSHA256().Write(pubkey.Bytes().data(), pubkey.Bytes().size()).Finalize(hash.begin());
            BOOST_CHECK(pubkey.GetID() == QuantumKeyID{hash});

            // From the secret alone.
            const auto restored{QuantumKey::FromSecret(*info, key->Secret())};
            BOOST_REQUIRE(restored);
            BOOST_CHECK(restored->GetPubKey() == pubkey);
            BOOST_CHECK(!QuantumKey::FromSecret(*info, std::span{key->Secret()}.first(info->seckey_bytes - 1)));
            const pq::SchemeInfo* other{info == &pq::kMLDSA87Info ? &pq::kMLDSA44Info : &pq::kMLDSA87Info};
            BOOST_CHECK(!QuantumKey::FromSecret(*other, key->Secret()));

            // It signs, and the signature belongs to this key only.
            const Bytes msg(64, 0x33);
            Bytes sig;
            BOOST_REQUIRE(key->Sign(msg, sig));
            BOOST_CHECK(pq::VerifyPrefixed(msg, sig, pubkey.Bytes()));
            material.fill(0x5b);
            const auto second{QuantumKey::FromKeyMaterial(info->id, material)};
            BOOST_REQUIRE(second);
            BOOST_CHECK(second->GetPubKey() != pubkey);
            BOOST_CHECK(!pq::VerifyPrefixed(msg, sig, second->GetPubKey().Bytes()));

            // Public keys that are not valid.
            Bytes bytes{pubkey.Bytes()};
            bytes.pop_back();
            BOOST_CHECK(!QuantumPubKey{bytes}.IsValid());
            BOOST_CHECK(QuantumPubKey{bytes}.Scheme() == nullptr);
            bytes = pubkey.Bytes();
            bytes[0] = 0x0c;
            BOOST_CHECK(!QuantumPubKey{bytes}.IsValid());
        }
    }
    BOOST_CHECK(!QuantumPubKey{}.IsValid());
    BOOST_CHECK(!QuantumKey{}.IsValid());
    Bytes sig{1, 2, 3};
    BOOST_CHECK(!QuantumKey{}.Sign(Bytes(64, 0), sig));
    BOOST_CHECK(sig.empty());

    // Key stores.
    const QuantumKey& key{*MLDSA44().pq};
    const QuantumKeyID id{key.GetPubKey().GetID()};
    const QuantumKeyID other_id{Falcon512().pq->GetPubKey().GetID()};
    FlatSigningProvider flat;
    QuantumKey out;
    BOOST_CHECK(!flat.GetQuantumKey(id, out));
    flat.quantum_keys.emplace(id, key);
    BOOST_CHECK(flat.GetQuantumKey(id, out));
    BOOST_CHECK(out.GetPubKey() == key.GetPubKey());
    BOOST_CHECK(!flat.GetQuantumKey(other_id, out));

    FlatSigningProvider merged;
    merged.quantum_keys.emplace(other_id, *Falcon512().pq);
    merged.Merge(FlatSigningProvider{flat});
    BOOST_CHECK(merged.GetQuantumKey(id, out));
    BOOST_CHECK(merged.GetQuantumKey(other_id, out));

    BOOST_CHECK(HidingSigningProvider(&flat, /*hide_secret=*/false, /*hide_origin=*/true).GetQuantumKey(id, out));
    BOOST_CHECK(!HidingSigningProvider(&flat, /*hide_secret=*/true, /*hide_origin=*/false).GetQuantumKey(id, out));

    MultiSigningProvider multi;
    BOOST_CHECK(!multi.GetQuantumKey(id, out));
    multi.AddProvider(std::make_unique<FlatSigningProvider>());
    multi.AddProvider(std::make_unique<FlatSigningProvider>(flat));
    BOOST_CHECK(multi.GetQuantumKey(id, out));
    BOOST_CHECK(!multi.GetQuantumKey(other_id, out));

    BOOST_CHECK(!DUMMY_SIGNING_PROVIDER.GetQuantumKey(id, out));

    // A key store that answers with another key than the one asked for does not get a signature.
    FlatSigningProvider wrong;
    wrong.quantum_keys.emplace(id, *MakePQKey(pq::SchemeId::MLDSA_44, 0x70).pq);
    Spend spend{SingleKeyScript(MLDSA44())};
    wrong.scripts.emplace(CScriptID{spend.script}, spend.script);
    BOOST_CHECK(!spend.Sign(wrong));
    BOOST_CHECK(spend.Witness().empty());
}

// The PSBT record for the signature of one key of a PQ script.
BOOST_AUTO_TEST_CASE(psbt_record)
{
    const Bytes sig{0x01, 0x02, 0x03, SIGHASH_ALL};
    for (const SignKey& key : keys) {
        const PSBTProprietary entry{bells_psbt::MakeQuantumSig(key.pubkey, sig)};
        // The key of the record: type 0xFC, the identifier with its length, the subtype, the key of the script.
        Bytes expected{0xfc, 0x05, 'b', 'e', 'l', 'l', 's', 0x01};
        expected.insert(expected.end(), key.pubkey.begin(), key.pubkey.end());
        BOOST_CHECK_MESSAGE(entry.key == expected, key.name);
        BOOST_CHECK(entry.identifier == Bytes({'b', 'e', 'l', 'l', 's'}));
        BOOST_CHECK_EQUAL(entry.subtype, 1U);
        BOOST_CHECK(entry.value == sig);
        const auto decoded{bells_psbt::DecodeQuantumSig(entry)};
        BOOST_REQUIRE_MESSAGE(decoded, key.name);
        BOOST_CHECK(decoded->first == key.pubkey);
        BOOST_CHECK(decoded->second == sig);
    }

    const PSBTProprietary good{bells_psbt::MakeQuantumSig(MLDSA44().pubkey, sig)};
    const auto changed{[&](const std::function<void(PSBTProprietary&)>& change) {
        PSBTProprietary entry{good};
        change(entry);
        return bells_psbt::DecodeQuantumSig(entry).has_value();
    }};
    BOOST_CHECK(changed([](PSBTProprietary&) {}));
    // Another subtype, another identifier, no signature.
    BOOST_CHECK(!changed([](PSBTProprietary& e) { e.subtype = 2; }));
    BOOST_CHECK(!changed([](PSBTProprietary& e) { e.subtype = 0; }));
    BOOST_CHECK(!changed([](PSBTProprietary& e) { e.identifier = {'b', 'e', 'l', 'l'}; }));
    BOOST_CHECK(!changed([](PSBTProprietary& e) { e.identifier = {'B', 'e', 'l', 'l', 's'}; }));
    BOOST_CHECK(!changed([](PSBTProprietary& e) { e.value.clear(); }));
    // The key of the record does not go with its identifier and subtype, or has no key data.
    BOOST_CHECK(!changed([](PSBTProprietary& e) { e.key[0] = 0xfb; }));
    BOOST_CHECK(!changed([](PSBTProprietary& e) { e.key[2] = 'c'; }));
    BOOST_CHECK(!changed([](PSBTProprietary& e) { e.key[7] = 0x02; }));
    BOOST_CHECK(!changed([](PSBTProprietary& e) { e.key.resize(8); }));
    BOOST_CHECK(!changed([](PSBTProprietary& e) { e.key.resize(5); }));
    BOOST_CHECK(!changed([](PSBTProprietary& e) { e.key.clear(); }));
    // The key data is not a key of a PQ script: a byte less, a byte more, a prefix that is not known, 65 bytes of an ECDSA key.
    BOOST_CHECK(!changed([](PSBTProprietary& e) { e.key.pop_back(); }));
    BOOST_CHECK(!changed([](PSBTProprietary& e) { e.key.push_back(0x00); }));
    BOOST_CHECK(!changed([](PSBTProprietary& e) { e.key[8] = 0x0c; }));
    BOOST_CHECK(!changed([](PSBTProprietary& e) { e.key.resize(8); e.key.resize(8 + 65, 0x04); }));
}

// The PSBT record for the origin of a PQ key: the seed and the six hardened steps from it.
BOOST_AUTO_TEST_CASE(psbt_origin_record)
{
    constexpr uint32_t H{0x80000000U};
    const auto origin_of{[&](const SignKey& key, uint32_t index = 5) {
        const uint32_t scheme{key.pubkey[0]}; // the id of a scheme in a path is the prefix of its keys
        return QuantumKeyOrigin{key.pubkey, uint256{0xa5}, {pqhd::PURPOSE_QUANTUM | H, pqhd::COIN_TYPE_MAIN | H, scheme | H, 0 | H, 1 | H, index | H}};
    }};

    // The five PQ schemes
    for (size_t i = 0; i < 5; ++i) {
        const SignKey& key{keys[i]};
        const QuantumKeyOrigin origin{origin_of(key)};
        const PSBTProprietary entry{bells_psbt::MakeQuantumOrigin(origin)};
        // The key of the record: type 0xFC, the identifier with its length, the subtype, the PQ key.
        Bytes expected_key{0xfc, 0x05, 'b', 'e', 'l', 'l', 's', 0x02};
        expected_key.insert(expected_key.end(), key.pubkey.begin(), key.pubkey.end());
        BOOST_CHECK_MESSAGE(entry.key == expected_key, key.name);
        BOOST_CHECK_EQUAL(entry.subtype, 2U);
        // The value: the id of the seed, the number of steps, the steps as little-endian numbers.
        Bytes expected_value(32, 0x00);
        expected_value[0] = 0xa5;
        expected_value.push_back(0x06);
        for (const uint32_t step : origin.path) {
            for (int byte = 0; byte < 4; ++byte) expected_value.push_back(static_cast<unsigned char>(step >> (8 * byte)));
        }
        BOOST_CHECK_MESSAGE(entry.value == expected_value, key.name);
        BOOST_CHECK_EQUAL(entry.value.size(), 57U);
        BOOST_CHECK(bells_psbt::IsQuantumOriginRecord(entry));
        const auto decoded{bells_psbt::DecodeQuantumOrigin(entry)};
        BOOST_REQUIRE_MESSAGE(decoded, key.name);
        BOOST_CHECK(*decoded == origin);
        // It is no signature record, and a signature record is no origin record
        BOOST_CHECK(!bells_psbt::DecodeQuantumSig(entry));
        BOOST_CHECK(!bells_psbt::DecodeQuantumOrigin(bells_psbt::MakeQuantumSig(key.pubkey, Bytes{0x01, SIGHASH_ALL})));
        BOOST_CHECK(!bells_psbt::IsQuantumOriginRecord(bells_psbt::MakeQuantumSig(key.pubkey, Bytes{0x01, SIGHASH_ALL})));
    }

    const QuantumKeyOrigin good_origin{origin_of(MLDSA44())};
    const PSBTProprietary good{bells_psbt::MakeQuantumOrigin(good_origin)};
    const auto changed{[&](const std::function<void(PSBTProprietary&)>& change) {
        PSBTProprietary entry{good};
        change(entry);
        return bells_psbt::DecodeQuantumOrigin(entry).has_value();
    }};
    const auto with_path{[&](const std::function<void(QuantumKeyOrigin&)>& change) {
        QuantumKeyOrigin origin{good_origin};
        change(origin);
        return bells_psbt::DecodeQuantumOrigin(bells_psbt::MakeQuantumOrigin(origin)).has_value();
    }};
    BOOST_CHECK(changed([](PSBTProprietary&) {}));
    BOOST_CHECK(with_path([](QuantumKeyOrigin&) {}));
    // Another subtype or identifier
    BOOST_CHECK(!changed([](PSBTProprietary& e) { e.subtype = 1; }));
    BOOST_CHECK(!changed([](PSBTProprietary& e) { e.subtype = 3; }));
    BOOST_CHECK(!changed([](PSBTProprietary& e) { e.identifier = {'B', 'e', 'l', 'l', 's'}; }));
    // The key of the record does not go with its identifier and subtype, or has no key data
    BOOST_CHECK(!changed([](PSBTProprietary& e) { e.key[0] = 0xfb; }));
    BOOST_CHECK(!changed([](PSBTProprietary& e) { e.key[7] = 0x01; }));
    BOOST_CHECK(!changed([](PSBTProprietary& e) { e.key.resize(8); }));
    BOOST_CHECK(!changed([](PSBTProprietary& e) { e.key.clear(); }));
    // The key data is not a PQ key: a byte less or more, an unknown prefix, an ECDSA key, a Schnorr key
    BOOST_CHECK(!changed([](PSBTProprietary& e) { e.key.pop_back(); }));
    BOOST_CHECK(!changed([](PSBTProprietary& e) { e.key.push_back(0x00); }));
    BOOST_CHECK(!changed([](PSBTProprietary& e) { e.key[8] = 0x0c; }));
    BOOST_CHECK(!changed([&](PSBTProprietary& e) { e.key.resize(8); e.key.insert(e.key.end(), EC().pubkey.begin(), EC().pubkey.end()); }));
    BOOST_CHECK(!changed([&](PSBTProprietary& e) { e.key.resize(8); e.key.insert(e.key.end(), Schnorr().pubkey.begin(), Schnorr().pubkey.end()); }));
    // The value: empty, a byte less or more, five steps, seven steps, the count as a longer number
    BOOST_CHECK(!changed([](PSBTProprietary& e) { e.value.clear(); }));
    BOOST_CHECK(!changed([](PSBTProprietary& e) { e.value.pop_back(); }));
    BOOST_CHECK(!changed([](PSBTProprietary& e) { e.value.push_back(0x80); }));
    BOOST_CHECK(!changed([](PSBTProprietary& e) { e.value[32] = 0x05; }));
    BOOST_CHECK(!changed([](PSBTProprietary& e) { e.value[32] = 0x07; }));
    BOOST_CHECK(!changed([](PSBTProprietary& e) { e.value[32] = 0x05; e.value.resize(e.value.size() - 4); }));
    BOOST_CHECK(!changed([](PSBTProprietary& e) { e.value[32] = 0x07; e.value.insert(e.value.end(), {0x00, 0x00, 0x00, 0x80}); }));
    BOOST_CHECK(!changed([](PSBTProprietary& e) { e.value.insert(e.value.begin() + 33, {0x00, 0x00}); e.value[32] = 0xfd; e.value[33] = 0x06; }));
    // The path: a step without the hardened bit at each place, an unknown purpose or coin type,
    // the scheme of another key, a scheme that does not exist
    for (size_t step = 0; step < 6; ++step) {
        BOOST_CHECK_MESSAGE(!with_path([&](QuantumKeyOrigin& o) { o.path[step] &= ~H; }), step);
    }
    BOOST_CHECK(!with_path([&](QuantumKeyOrigin& o) { o.path[0] = 84 | H; }));
    BOOST_CHECK(!with_path([&](QuantumKeyOrigin& o) { o.path[1] = 0 | H; }));
    BOOST_CHECK(!with_path([&](QuantumKeyOrigin& o) { o.path[2] = uint32_t{Falcon512().pubkey[0]} | H; }));
    BOOST_CHECK(!with_path([&](QuantumKeyOrigin& o) { o.path[2] = 0x0c | H; }));
    BOOST_CHECK(!with_path([&](QuantumKeyOrigin& o) { o.path[2] = 0x109 | H; }));
    // a side that is neither receiving nor change
    BOOST_CHECK(!with_path([&](QuantumKeyOrigin& o) { o.path[4] = 2 | H; }));
    // The other purpose, the other coin type, the receiving side, any account and index
    BOOST_CHECK(with_path([&](QuantumKeyOrigin& o) { o.path[0] = pqhd::PURPOSE_QUANTUM_HYBRID | H; }));
    BOOST_CHECK(with_path([&](QuantumKeyOrigin& o) { o.path[1] = pqhd::COIN_TYPE_TEST | H; }));
    BOOST_CHECK(with_path([&](QuantumKeyOrigin& o) { o.path[4] = 0 | H; }));
    BOOST_CHECK(with_path([&](QuantumKeyOrigin& o) { o.path[3] = 0xffffffffU; o.path[5] = 0xffffffffU; }));

    // What a wallet does with the records of a PSBT: compare, and add what is missing if asked to
    const QuantumKeyOrigin falcon{origin_of(Falcon512())};
    const QuantumKeyOrigin mldsa{origin_of(MLDSA44())};
    const std::map<QuantumKeyID, QuantumKeyOrigin> known{{QuantumPubKey{falcon.pubkey}.GetID(), falcon}, {QuantumPubKey{mldsa.pubkey}.GetID(), mldsa}};
    const PSBTProprietary sig_record{bells_psbt::MakeQuantumSig(falcon.pubkey, Bytes{0x01, SIGHASH_ALL})};
    std::set<PSBTProprietary> records{sig_record};
    BOOST_CHECK(bells_psbt::UpdateQuantumOrigins(records, known, /*add=*/false));
    BOOST_CHECK(records == std::set<PSBTProprietary>{sig_record});
    BOOST_CHECK(bells_psbt::UpdateQuantumOrigins(records, known, /*add=*/true));
    const std::set<PSBTProprietary> filled{sig_record, bells_psbt::MakeQuantumOrigin(falcon), bells_psbt::MakeQuantumOrigin(mldsa)};
    BOOST_CHECK(records == filled);
    BOOST_CHECK(records.find(bells_psbt::MakeQuantumOrigin(falcon))->value == bells_psbt::MakeQuantumOrigin(falcon).value);
    // again, and with nothing known
    BOOST_CHECK(bells_psbt::UpdateQuantumOrigins(records, known, /*add=*/true));
    BOOST_CHECK(bells_psbt::UpdateQuantumOrigins(records, {}, /*add=*/true));
    BOOST_CHECK(records == filled);
    // A record that names another index, another seed, or has a value that is no origin: refused, nothing changed
    for (int kind = 0; kind < 3; ++kind) {
        PSBTProprietary other{bells_psbt::MakeQuantumOrigin(origin_of(MLDSA44(), 6))};
        if (kind == 1) { other = bells_psbt::MakeQuantumOrigin(mldsa); other.value[31] ^= 0x01; }
        if (kind == 2) { other = bells_psbt::MakeQuantumOrigin(mldsa); other.value.pop_back(); }
        for (const bool add : {false, true}) {
            std::set<PSBTProprietary> with_other{sig_record, other};
            BOOST_CHECK_MESSAGE(!bells_psbt::UpdateQuantumOrigins(with_other, known, add), kind);
            BOOST_CHECK_EQUAL(with_other.size(), 2U);
            BOOST_CHECK(with_other.find(other)->value == other.value);
        }
        // The record of a key that is not known is left alone
        std::set<PSBTProprietary> foreign{other};
        BOOST_CHECK(bells_psbt::UpdateQuantumOrigins(foreign, {{QuantumPubKey{falcon.pubkey}.GetID(), falcon}}, /*add=*/true));
        BOOST_CHECK_EQUAL(foreign.size(), 2U);
        BOOST_CHECK(foreign.find(other)->value == other.value);

        // Two sets of records are merged if no key has two origins and every origin record is valid
        const std::set<PSBTProprietary> one{sig_record, bells_psbt::MakeQuantumOrigin(mldsa)};
        const std::set<PSBTProprietary> two{other};
        BOOST_CHECK(!bells_psbt::QuantumOriginsCompatible(one, two));
        BOOST_CHECK(!bells_psbt::QuantumOriginsCompatible(two, one));
        // on its own a set with an invalid origin record is not compatible with anything
        BOOST_CHECK_EQUAL(bells_psbt::QuantumOriginsCompatible(two, {}), kind != 2);
        BOOST_CHECK_EQUAL(bells_psbt::QuantumOriginsCompatible({}, two), kind != 2);
        BOOST_CHECK_EQUAL(bells_psbt::QuantumOriginsCompatible(two, two), kind != 2);
    }
    BOOST_CHECK(bells_psbt::QuantumOriginsCompatible(filled, filled));
    BOOST_CHECK(bells_psbt::QuantumOriginsCompatible(filled, {}));
    BOOST_CHECK(bells_psbt::QuantumOriginsCompatible({bells_psbt::MakeQuantumOrigin(falcon)}, {bells_psbt::MakeQuantumOrigin(mldsa), sig_record}));

    // Whole PSBTs: the same rule in the inputs and in the outputs
    Spend spend{SingleKeyScript(MLDSA44())};
    const PartiallySignedTransaction blank{spend.MakePSBT()};
    for (const bool in_output : {false, true}) {
        const auto with_record{[&](const QuantumKeyOrigin& origin) {
            PartiallySignedTransaction psbt{blank};
            (in_output ? psbt.outputs[0].m_proprietary : psbt.inputs[Spend::SPEND_INPUT].m_proprietary).insert(bells_psbt::MakeQuantumOrigin(origin));
            return psbt;
        }};
        PartiallySignedTransaction merged{blank};
        BOOST_CHECK(merged.Merge(with_record(mldsa)));
        BOOST_CHECK(merged.Merge(with_record(falcon)));
        BOOST_CHECK(merged.Merge(with_record(mldsa)));
        BOOST_CHECK_EQUAL((in_output ? merged.outputs[0].m_proprietary : merged.inputs[Spend::SPEND_INPUT].m_proprietary).size(), 2U);
        const PartiallySignedTransaction before{merged};
        BOOST_CHECK(!merged.Merge(with_record(origin_of(MLDSA44(), 6))));
        BOOST_CHECK(merged.inputs[Spend::SPEND_INPUT].m_proprietary == before.inputs[Spend::SPEND_INPUT].m_proprietary);
        BOOST_CHECK(merged.outputs[0].m_proprietary == before.outputs[0].m_proprietary);
        PartiallySignedTransaction other{with_record(origin_of(MLDSA44(), 6))};
        BOOST_CHECK(!other.Merge(before));
    }
}

// The origins of the keys of a PQ script reach a PSBT from the provider, on the way of the BIP 32
// derivations: for the PQ keys the record of their own, for an ECDSA key the BIP 32 record, for a
// Schnorr key the BIP 32 record of 32-byte keys.
BOOST_AUTO_TEST_CASE(psbt_origins_from_the_provider)
{
    constexpr uint32_t H{0x80000000U};
    const auto origin_of{[&](const SignKey& key, uint32_t index = 5) {
        const uint32_t scheme{key.pubkey[0]};
        return QuantumKeyOrigin{key.pubkey, uint256{0xa5}, {pqhd::PURPOSE_QUANTUM | H, pqhd::COIN_TYPE_MAIN | H, scheme | H, 0 | H, 1 | H, index | H}};
    }};
    const QuantumKeyOrigin mldsa{origin_of(MLDSA44())};
    const QuantumKeyOrigin falcon{origin_of(Falcon512())};
    const QuantumKeyID mldsa_id{QuantumPubKey{mldsa.pubkey}.GetID()};
    const QuantumKeyID falcon_id{QuantumPubKey{falcon.pubkey}.GetID()};
    KeyOriginInfo ec_info, schnorr_info;
    ec_info.fingerprint[0] = 0x11;
    ec_info.path = {84 | H, 1 | H, 0 | H, 0, 7};
    schnorr_info.fingerprint[0] = 0x22;
    schnorr_info.path = {86 | H, 1 | H, 0 | H, 1, 9};
    const CPubKey ec_pubkey{EC().ec.GetPubKey()};
    const CPubKey schnorr_full{Schnorr().ec.GetPubKey()};
    const XOnlyPubKey schnorr_xonly{schnorr_full};

    // What the providers answer
    {
        FlatSigningProvider flat;
        flat.quantum_origins.emplace(mldsa_id, mldsa);
        QuantumKeyOrigin got;
        BOOST_CHECK(flat.GetQuantumKeyOrigin(mldsa_id, got) && got == mldsa);
        BOOST_CHECK(!flat.GetQuantumKeyOrigin(falcon_id, got));
        BOOST_CHECK(!DUMMY_SIGNING_PROVIDER.GetQuantumKeyOrigin(mldsa_id, got));
        QuantumKeyOrigin hidden;
        BOOST_CHECK(!HidingSigningProvider(&flat, /*hide_secret=*/false, /*hide_origin=*/true).GetQuantumKeyOrigin(mldsa_id, hidden));
        BOOST_CHECK(HidingSigningProvider(&flat, /*hide_secret=*/true, /*hide_origin=*/false).GetQuantumKeyOrigin(mldsa_id, hidden) && hidden == mldsa);
        MultiSigningProvider multi;
        multi.AddProvider(std::make_unique<FlatSigningProvider>());
        multi.AddProvider(std::make_unique<FlatSigningProvider>(flat));
        QuantumKeyOrigin from_multi;
        BOOST_CHECK(multi.GetQuantumKeyOrigin(mldsa_id, from_multi) && from_multi == mldsa);
        BOOST_CHECK(!multi.GetQuantumKeyOrigin(falcon_id, from_multi));
    }

    // A script with a key of each kind that has an origin, and one PQ key that the provider has no origin for
    const SignKey& no_origin{keys[4]};
    const std::vector<const SignKey*> script_keys{&MLDSA44(), &EC(), &Falcon512(), &Schnorr(), &no_origin};
    Spend spend{AllOfScript(script_keys)};
    spend.tx.vout[0].scriptPubKey = OutputScript(spend.script); // the same script receives, as change does
    const auto with_origins{[&](FlatSigningProvider provider) {
        provider.quantum_origins.emplace(mldsa_id, mldsa);
        provider.quantum_origins.emplace(falcon_id, falcon);
        provider.origins.emplace(ec_pubkey.GetID(), std::make_pair(ec_pubkey, ec_info));
        provider.origins.emplace(schnorr_full.GetID(), std::make_pair(schnorr_full, schnorr_info));
        return provider;
    }};
    const FlatSigningProvider updater{with_origins(spend.Provider({}))};
    const std::set<PSBTProprietary> both_origins{bells_psbt::MakeQuantumOrigin(mldsa), bells_psbt::MakeQuantumOrigin(falcon)};
    const auto origin_records{[](const std::set<PSBTProprietary>& records) {
        std::set<PSBTProprietary> ret;
        for (const PSBTProprietary& entry : records) {
            if (bells_psbt::IsQuantumOriginRecord(entry)) ret.insert(entry);
        }
        return ret;
    }};
    const auto values_equal{[](const std::set<PSBTProprietary>& a, const std::set<PSBTProprietary>& b) {
        return std::ranges::equal(a, b, [](const PSBTProprietary& x, const PSBTProprietary& y) { return x.key == y.key && x.value == y.value; });
    }};
    const auto check_ec_origins{[&](const auto& in_or_out, bool expected) {
        BOOST_CHECK_EQUAL(in_or_out.hd_keypaths.size(), expected ? 1U : 0U);
        BOOST_CHECK_EQUAL(in_or_out.m_tap_bip32_paths.size(), expected ? 1U : 0U);
        if (!expected) return;
        const auto ec_it{in_or_out.hd_keypaths.find(ec_pubkey)};
        BOOST_REQUIRE(ec_it != in_or_out.hd_keypaths.end());
        BOOST_CHECK(ec_it->second.fingerprint[0] == 0x11 && ec_it->second.path == ec_info.path);
        const auto schnorr_it{in_or_out.m_tap_bip32_paths.find(schnorr_xonly)};
        BOOST_REQUIRE(schnorr_it != in_or_out.m_tap_bip32_paths.end());
        BOOST_CHECK(schnorr_it->second.first.empty()); // no leaves in a PQ script
        BOOST_CHECK(schnorr_it->second.second.fingerprint[0] == 0x22 && schnorr_it->second.second.path == schnorr_info.path);
    }};

    // An updater: no secret key
    {
        PartiallySignedTransaction psbt{spend.MakePSBT()};
        const auto result{SignPSBT(psbt, updater, /*finalize=*/false)};
        BOOST_CHECK(!result && result.error() == common::PSBTError::INCOMPLETE);
        const PSBTInput& input{psbt.inputs[Spend::SPEND_INPUT]};
        BOOST_CHECK(input.witness_script == spend.script);
        BOOST_CHECK(values_equal(input.m_proprietary, both_origins)); // and no signature record
        check_ec_origins(input, true);
        // The other input is not touched
        BOOST_CHECK(psbt.inputs[0].m_proprietary.empty());
        // Written and read, and decoded
        const PartiallySignedTransaction read{RoundTrip(psbt)};
        BOOST_CHECK(values_equal(read.inputs[Spend::SPEND_INPUT].m_proprietary, both_origins));
        check_ec_origins(read.inputs[Spend::SPEND_INPUT], true);
        // Again: nothing changes
        const PartiallySignedTransaction once{psbt};
        BOOST_CHECK(!SignPSBT(psbt, updater, /*finalize=*/false));
        BOOST_CHECK(values_equal(psbt.inputs[Spend::SPEND_INPUT].m_proprietary, once.inputs[Spend::SPEND_INPUT].m_proprietary));

        // The outputs: the one with the script, and not the other
        UpdatePSBTOutput(updater, psbt, 0);
        UpdatePSBTOutput(updater, psbt, 1);
        BOOST_CHECK(psbt.outputs[0].witness_script == spend.script);
        BOOST_CHECK(values_equal(psbt.outputs[0].m_proprietary, both_origins));
        check_ec_origins(psbt.outputs[0], true);
        BOOST_CHECK(psbt.outputs[1].m_proprietary.empty());
        check_ec_origins(psbt.outputs[1], false);
        const PartiallySignedTransaction read_out{RoundTrip(psbt)};
        BOOST_CHECK(values_equal(read_out.outputs[0].m_proprietary, both_origins));
        check_ec_origins(read_out.outputs[0], true);
    }

    // Origins hidden: the script is still filled in
    {
        PartiallySignedTransaction psbt{spend.MakePSBT()};
        const HidingSigningProvider hiding{&updater, /*hide_secret=*/true, /*hide_origin=*/true};
        BOOST_CHECK(!SignPSBT(psbt, hiding, /*finalize=*/false));
        BOOST_CHECK(psbt.inputs[Spend::SPEND_INPUT].witness_script == spend.script);
        BOOST_CHECK(psbt.inputs[Spend::SPEND_INPUT].m_proprietary.empty());
        check_ec_origins(psbt.inputs[Spend::SPEND_INPUT], false);
        UpdatePSBTOutput(hiding, psbt, 0);
        BOOST_CHECK(psbt.outputs[0].witness_script == spend.script);
        BOOST_CHECK(psbt.outputs[0].m_proprietary.empty());
        check_ec_origins(psbt.outputs[0], false);
    }

    // A signer that knows no origins, then the updater: the origins of keys that have their
    // signature are added too. Then a finalizer.
    {
        PartiallySignedTransaction psbt{spend.MakePSBT()};
        const FlatSigningProvider signer{spend.Provider(script_keys)};
        BOOST_CHECK(SignPSBT(psbt, signer, /*finalize=*/false));
        BOOST_CHECK_EQUAL(QuantumSigs(psbt).size(), 5U);
        BOOST_CHECK(origin_records(psbt.inputs[Spend::SPEND_INPUT].m_proprietary).empty());
        check_ec_origins(psbt.inputs[Spend::SPEND_INPUT], false);
        BOOST_CHECK(SignPSBT(psbt, updater, /*finalize=*/false));
        BOOST_CHECK_EQUAL(QuantumSigs(psbt).size(), 5U);
        BOOST_CHECK(values_equal(origin_records(psbt.inputs[Spend::SPEND_INPUT].m_proprietary), both_origins));
        check_ec_origins(psbt.inputs[Spend::SPEND_INPUT], true);

        BOOST_CHECK(FinalizeInput(psbt));
        CHECK_RESULT(spend.VerifyFinal(psbt), SCRIPT_ERR_OK);
        // A final input keeps no signature and no origin of a PQ key, and no BIP 32 record of the
        // ECDSA key. The record of the Schnorr key stays, as the records of 32-byte keys stay in
        // a final Taproot input.
        BOOST_CHECK(psbt.inputs[Spend::SPEND_INPUT].m_proprietary.empty());
        BOOST_CHECK(psbt.inputs[Spend::SPEND_INPUT].hd_keypaths.empty());
        BOOST_CHECK_EQUAL(psbt.inputs[Spend::SPEND_INPUT].m_tap_bip32_paths.size(), 1U);
    }

    // A signer with keys and origins, in one step
    {
        PartiallySignedTransaction psbt{spend.MakePSBT()};
        BOOST_CHECK(SignPSBT(psbt, with_origins(spend.Provider(script_keys)), /*finalize=*/false));
        BOOST_CHECK_EQUAL(QuantumSigs(psbt).size(), 5U);
        BOOST_CHECK(values_equal(origin_records(psbt.inputs[Spend::SPEND_INPUT].m_proprietary), both_origins));
        check_ec_origins(psbt.inputs[Spend::SPEND_INPUT], true);
    }

    // A record that is there is not replaced. Whoever fills a PSBT compares first:
    const PSBTProprietary other_index{bells_psbt::MakeQuantumOrigin(origin_of(MLDSA44(), 6))};
    {
        PartiallySignedTransaction psbt{spend.MakePSBT()};
        psbt.inputs[Spend::SPEND_INPUT].m_proprietary.insert(other_index);
        BOOST_CHECK(!SignPSBT(psbt, updater, /*finalize=*/false));
        BOOST_CHECK(values_equal(psbt.inputs[Spend::SPEND_INPUT].m_proprietary, {other_index, bells_psbt::MakeQuantumOrigin(falcon)}));
    }
    PSBTProprietary other_seed{bells_psbt::MakeQuantumOrigin(mldsa)};
    other_seed.value[31] ^= 0x01;
    PSBTProprietary not_valid{bells_psbt::MakeQuantumOrigin(mldsa)};
    not_valid.value.pop_back();
    const PSBTProprietary unknown_key{bells_psbt::MakeQuantumOrigin(origin_of(no_origin))};
    const PSBTProprietary sig_record{bells_psbt::MakeQuantumSig(mldsa.pubkey, Bytes{0x01, SIGHASH_ALL})};
    BOOST_CHECK(bells_psbt::QuantumOriginsMatchProvider({}, updater));
    BOOST_CHECK(bells_psbt::QuantumOriginsMatchProvider(both_origins, updater));
    BOOST_CHECK(bells_psbt::QuantumOriginsMatchProvider({sig_record, unknown_key, bells_psbt::MakeQuantumOrigin(falcon)}, updater));
    BOOST_CHECK(!bells_psbt::QuantumOriginsMatchProvider({other_index}, updater));
    BOOST_CHECK(!bells_psbt::QuantumOriginsMatchProvider({bells_psbt::MakeQuantumOrigin(falcon), other_seed}, updater));
    // a record that is no origin is passed over; a provider that knows nothing, or hides it, has nothing to compare
    BOOST_CHECK(bells_psbt::QuantumOriginsMatchProvider({not_valid}, updater));
    BOOST_CHECK(bells_psbt::QuantumOriginsMatchProvider({other_index}, DUMMY_SIGNING_PROVIDER));
    BOOST_CHECK(bells_psbt::QuantumOriginsMatchProvider({other_index}, HidingSigningProvider(&updater, /*hide_secret=*/true, /*hide_origin=*/true)));
    BOOST_CHECK(!bells_psbt::QuantumOriginsMatchProvider({other_index}, HidingSigningProvider(&updater, /*hide_secret=*/true, /*hide_origin=*/false)));

    // Why PSBTs are not combined
    using Conflict = bells_psbt::QuantumOriginConflict;
    const PSBTProprietary good{bells_psbt::MakeQuantumOrigin(mldsa)};
    BOOST_CHECK(bells_psbt::FindQuantumOriginConflict(std::set<PSBTProprietary>{good, sig_record}, std::set<PSBTProprietary>{good}) == Conflict::NONE);
    BOOST_CHECK(bells_psbt::FindQuantumOriginConflict(std::set<PSBTProprietary>{good}, std::set<PSBTProprietary>{other_index}) == Conflict::TWO_ORIGINS);
    BOOST_CHECK(bells_psbt::FindQuantumOriginConflict(std::set<PSBTProprietary>{other_seed}, std::set<PSBTProprietary>{good}) == Conflict::TWO_ORIGINS);
    BOOST_CHECK(bells_psbt::FindQuantumOriginConflict(std::set<PSBTProprietary>{not_valid}, std::set<PSBTProprietary>{}) == Conflict::INVALID_RECORD);
    BOOST_CHECK(bells_psbt::FindQuantumOriginConflict(std::set<PSBTProprietary>{}, std::set<PSBTProprietary>{not_valid}) == Conflict::INVALID_RECORD);
    // next to a valid record of the same key, on either side, it is still the record that is not valid
    BOOST_CHECK(bells_psbt::FindQuantumOriginConflict(std::set<PSBTProprietary>{good}, std::set<PSBTProprietary>{not_valid}) == Conflict::INVALID_RECORD);
    BOOST_CHECK(bells_psbt::FindQuantumOriginConflict(std::set<PSBTProprietary>{not_valid}, std::set<PSBTProprietary>{good}) == Conflict::INVALID_RECORD);
    BOOST_CHECK(bells_psbt::FindQuantumOriginConflict(std::set<PSBTProprietary>{other_index}, std::set<PSBTProprietary>{good}) == Conflict::TWO_ORIGINS);
    const PartiallySignedTransaction blank{spend.MakePSBT()};
    for (const bool in_output : {false, true}) {
        const auto with_record{[&](const PSBTProprietary& entry) {
            PartiallySignedTransaction psbt{blank};
            (in_output ? psbt.outputs[1].m_proprietary : psbt.inputs[Spend::SPEND_INPUT].m_proprietary).insert(entry);
            return psbt;
        }};
        const auto check{[&](const std::vector<PartiallySignedTransaction>& psbts, bool combines, Conflict conflict) {
            BOOST_CHECK_EQUAL(CombinePSBTs(psbts).has_value(), combines);
            BOOST_CHECK(bells_psbt::FindQuantumOriginConflict(psbts) == conflict);
        }};
        check({blank}, true, Conflict::NONE);
        check({blank, with_record(good), with_record(bells_psbt::MakeQuantumOrigin(falcon)), with_record(good)}, true, Conflict::NONE);
        check({with_record(good), with_record(other_index)}, false, Conflict::TWO_ORIGINS);
        check({with_record(other_index), blank, with_record(good)}, false, Conflict::TWO_ORIGINS);
        check({blank, with_record(good), blank, with_record(other_seed)}, false, Conflict::TWO_ORIGINS);
        check({blank, with_record(not_valid)}, false, Conflict::INVALID_RECORD);
        check({with_record(not_valid), blank}, false, Conflict::INVALID_RECORD);
        // The record that is met first decides
        check({blank, with_record(not_valid), with_record(good)}, false, Conflict::INVALID_RECORD);
        check({with_record(good), with_record(other_index), with_record(not_valid)}, false, Conflict::TWO_ORIGINS);
        // Another transaction: that is the reason then, whatever the records say after it
        Spend other_spend{SingleKeyScript(MLDSA44())};
        other_spend.tx.nLockTime = 78;
        const PartiallySignedTransaction other_tx{other_spend.MakePSBT()};
        check({blank, other_tx}, false, Conflict::NONE);
        check({with_record(good), other_tx, with_record(other_index)}, false, Conflict::NONE);
        check({with_record(good), with_record(other_index), other_tx}, false, Conflict::TWO_ORIGINS);
    }
}

// Two signers, one after the other, and a finalizer that has nothing but the PSBT.
BOOST_AUTO_TEST_CASE(psbt_signers_in_turn)
{
    const std::vector<const SignKey*> script_keys{&Falcon512(), &MLDSA44(), &EC()};
    Spend spend{MultisigScript(2, script_keys)};
    PartiallySignedTransaction psbt{spend.MakePSBT()};
    BOOST_CHECK(QuantumSigs(psbt).empty());

    // A signer that does not know the script adds nothing.
    {
        PartiallySignedTransaction copy{psbt};
        const auto result{SignPSBT(copy, spend.Provider({&Falcon512()}, /*with_script=*/false), /*finalize=*/true)};
        BOOST_REQUIRE(!result);
        BOOST_CHECK(result.error() == common::PSBTError::INCOMPLETE);
        BOOST_CHECK(QuantumSigs(copy).empty());
        BOOST_CHECK(copy.inputs[Spend::SPEND_INPUT].witness_script.empty());
    }

    // The first signer: its signature and the script are in the PSBT, the input is not final.
    auto result{SignPSBT(psbt, spend.Provider({&Falcon512()}), /*finalize=*/true)};
    BOOST_REQUIRE(!result);
    BOOST_CHECK(result.error() == common::PSBTError::INCOMPLETE);
    BOOST_CHECK(KeysOf(QuantumSigs(psbt)) == std::set<Bytes>{Falcon512().pubkey});
    BOOST_CHECK_EQUAL(QuantumSigs(psbt).at(Falcon512().pubkey).back(), SIGHASH_ALL);
    BOOST_CHECK(psbt.inputs[Spend::SPEND_INPUT].witness_script == spend.script);
    BOOST_CHECK(psbt.inputs[Spend::SPEND_INPUT].final_script_witness.IsNull());
    BOOST_CHECK(psbt.inputs[Spend::SPEND_INPUT].partial_sigs.empty());
    BOOST_CHECK(!FinalizeInput(psbt));
    const Bytes first_sig{QuantumSigs(psbt).at(Falcon512().pubkey)};

    // What is still missing is reported by the HASH160 of the keys.
    {
        PartiallySignedTransaction copy{psbt};
        SignatureData missing;
        BOOST_CHECK(!SignPSBT(copy, DUMMY_SIGNING_PROVIDER, /*finalize=*/true, std::nullopt, &missing));
        BOOST_CHECK(missing.missing_witness_script.IsNull());
        BOOST_CHECK(missing.missing_sigs == (std::vector<CKeyID>{CKeyID{Hash160(MLDSA44().pubkey)}, CKeyID{Hash160(EC().pubkey)}}));
        SignatureData nothing;
        PartiallySignedTransaction fresh{spend.MakePSBT()};
        BOOST_CHECK(!SignPSBT(fresh, DUMMY_SIGNING_PROVIDER, /*finalize=*/true, std::nullopt, &nothing));
        BOOST_CHECK(!nothing.missing_witness_script.IsNull());
        BOOST_CHECK(nothing.missing_sigs.empty());
    }

    // The same signer once more: nothing changes. A Falcon signature differs each time it is made, so this
    // also shows that the signature of the PSBT is kept.
    psbt = RoundTrip(psbt);
    BOOST_CHECK(!SignPSBT(psbt, spend.Provider({&Falcon512()}), /*finalize=*/true));
    BOOST_CHECK(QuantumSigs(psbt) == (std::map<Bytes, Bytes>{{Falcon512().pubkey, first_sig}}));

    // The second signer does not finalize: both signatures are in the PSBT.
    {
        PartiallySignedTransaction copy{psbt};
        BOOST_CHECK(SignPSBT(copy, spend.Provider({&EC()}), /*finalize=*/false));
        BOOST_CHECK(KeysOf(QuantumSigs(copy)) == (std::set<Bytes>{Falcon512().pubkey, EC().pubkey}));
        BOOST_CHECK(copy.inputs[Spend::SPEND_INPUT].final_script_witness.IsNull());
        // The finalizer has no key and no script.
        copy = RoundTrip(copy);
        BOOST_CHECK(FinalizeInput(copy));
        BOOST_CHECK(QuantumSigs(copy).empty());
        BOOST_CHECK(copy.inputs[Spend::SPEND_INPUT].witness_script.empty());
        BOOST_REQUIRE_EQUAL(copy.inputs[Spend::SPEND_INPUT].final_script_witness.stack.size(), 4U);
        BOOST_CHECK(copy.inputs[Spend::SPEND_INPUT].final_script_witness.stack[1] == first_sig);
        CHECK_RESULT(spend.VerifyFinal(copy), SCRIPT_ERR_OK);
        // A final input is left as it is.
        const CScriptWitness final_witness{copy.inputs[Spend::SPEND_INPUT].final_script_witness};
        BOOST_CHECK(SignPSBT(copy, spend.Provider({&MLDSA44()}), /*finalize=*/true));
        BOOST_CHECK(copy.inputs[Spend::SPEND_INPUT].final_script_witness.stack == final_witness.stack);
        BOOST_CHECK(QuantumSigs(copy).empty());
    }

    // The second signer finalizes at once.
    BOOST_CHECK(SignPSBT(psbt, spend.Provider({&MLDSA44()}), /*finalize=*/true));
    BOOST_CHECK(QuantumSigs(psbt).empty());
    BOOST_REQUIRE_EQUAL(psbt.inputs[Spend::SPEND_INPUT].final_script_witness.stack.size(), 4U);
    BOOST_CHECK(psbt.inputs[Spend::SPEND_INPUT].final_script_witness.stack[1] == first_sig);
    CHECK_RESULT(spend.VerifyFinal(psbt), SCRIPT_ERR_OK);
    CHECK_RESULT(spend.VerifyFinal(RoundTrip(psbt)), SCRIPT_ERR_OK);
}

// Two signers that work on copies of the PSBT, which are then combined. All keys of a script, of two kinds.
BOOST_AUTO_TEST_CASE(psbt_signers_side_by_side)
{
    for (const bool pq_first : {false, true}) {
        const std::vector<const SignKey*> script_keys{pq_first ? &MLDSA44() : &EC(), pq_first ? &EC() : &MLDSA44()};
        Spend spend{AllOfScript(script_keys)};
        const PartiallySignedTransaction unsigned_psbt{spend.MakePSBT()};
        PartiallySignedTransaction with_ec{unsigned_psbt}, with_pq{unsigned_psbt};
        BOOST_CHECK(!SignPSBT(with_ec, spend.Provider({&EC()}), /*finalize=*/true));
        BOOST_CHECK(!SignPSBT(with_pq, spend.Provider({&MLDSA44()}), /*finalize=*/true));
        BOOST_CHECK(KeysOf(QuantumSigs(with_ec)) == std::set<Bytes>{EC().pubkey});
        BOOST_CHECK(KeysOf(QuantumSigs(with_pq)) == std::set<Bytes>{MLDSA44().pubkey});
        // The signature of the ECDSA key of a PQ script is not a partial signature of the usual kind.
        BOOST_CHECK(with_ec.inputs[Spend::SPEND_INPUT].partial_sigs.empty());

        for (const bool ec_first : {false, true}) {
            auto combined{CombinePSBTs(ec_first ? std::vector{RoundTrip(with_ec), RoundTrip(with_pq)} : std::vector{RoundTrip(with_pq), RoundTrip(with_ec)})};
            BOOST_REQUIRE(combined);
            BOOST_CHECK(KeysOf(QuantumSigs(*combined)) == (std::set<Bytes>{EC().pubkey, MLDSA44().pubkey}));
            BOOST_CHECK(combined->inputs[Spend::SPEND_INPUT].witness_script == spend.script);
            BOOST_CHECK(FinalizeInput(*combined));
            BOOST_REQUIRE_EQUAL(combined->inputs[Spend::SPEND_INPUT].final_script_witness.stack.size(), 3U);
            // The signature of the first key of the script is the last one before the script.
            BOOST_CHECK(combined->inputs[Spend::SPEND_INPUT].final_script_witness.stack[1] == QuantumSigs(pq_first ? with_pq : with_ec).begin()->second);
            CHECK_RESULT(spend.VerifyFinal(*combined), SCRIPT_ERR_OK);
        }

        // Combined with itself and with the PSBT without signatures: the one signature stays.
        auto same{CombinePSBTs({with_pq, unsigned_psbt, with_pq})};
        BOOST_REQUIRE(same);
        BOOST_CHECK(QuantumSigs(*same) == QuantumSigs(with_pq));
        BOOST_CHECK(!FinalizeInput(*same));
    }
}

// A signature that is not valid, and records that are not signatures.
BOOST_AUTO_TEST_CASE(psbt_bad_signature_and_other_records)
{
    const std::vector<const SignKey*> script_keys{&Falcon512(), &MLDSA44()};
    Spend spend{MultisigScript(2, script_keys)};
    PartiallySignedTransaction psbt{spend.MakePSBT()};
    BOOST_CHECK(!SignPSBT(psbt, spend.Provider({&MLDSA44()}), /*finalize=*/true));
    const Bytes good_sig{QuantumSigs(psbt).at(MLDSA44().pubkey)};

    // Records of another party and of another subtype, and one whose key data is not a key.
    PSBTProprietary foreign;
    foreign.identifier = {'o', 't', 'h', 'e', 'r'};
    foreign.subtype = 1;
    foreign.key = bells_psbt::MakeProprietaryKey(PSBT_IN_PROPRIETARY, foreign.identifier, foreign.subtype, Falcon512().pubkey);
    foreign.value = {0xaa, SIGHASH_ALL};
    PSBTProprietary other_subtype;
    other_subtype.identifier = {'b', 'e', 'l', 'l', 's'};
    other_subtype.subtype = 9;
    other_subtype.key = bells_psbt::MakeProprietaryKey(PSBT_IN_PROPRIETARY, other_subtype.identifier, other_subtype.subtype, Falcon512().pubkey);
    other_subtype.value = {0xbb, SIGHASH_ALL};
    PSBTProprietary no_key;
    no_key.identifier = {'b', 'e', 'l', 'l', 's'};
    no_key.subtype = 1;
    no_key.key = bells_psbt::MakeProprietaryKey(PSBT_IN_PROPRIETARY, no_key.identifier, no_key.subtype, Bytes(40, 0x07));
    no_key.value = {0xcc, SIGHASH_ALL};
    for (const PSBTProprietary& entry : {foreign, other_subtype, no_key}) BOOST_CHECK(psbt.inputs[Spend::SPEND_INPUT].m_proprietary.insert(entry).second);
    psbt = RoundTrip(psbt);
    BOOST_CHECK_EQUAL(psbt.inputs[Spend::SPEND_INPUT].m_proprietary.size(), 4U);
    BOOST_CHECK(KeysOf(QuantumSigs(psbt)) == std::set<Bytes>{MLDSA44().pubkey});
    // They are not taken for the signature of the Falcon key.
    BOOST_CHECK(!FinalizeInput(psbt));

    // A signature of the other signer that is not valid prevents finalization until replaced.
    {
        PartiallySignedTransaction bad{psbt};
        Bytes bad_sig{good_sig};
        bad_sig[bad_sig.size() / 2] ^= 0x01;
        BOOST_CHECK_EQUAL(std::erase_if(bad.inputs[Spend::SPEND_INPUT].m_proprietary, [](const PSBTProprietary& e) { return bells_psbt::DecodeQuantumSig(e).has_value(); }), 1U);
        bad.inputs[Spend::SPEND_INPUT].m_proprietary.insert(bells_psbt::MakeQuantumSig(MLDSA44().pubkey, bad_sig));
        const auto result{SignPSBT(bad, spend.Provider({&Falcon512()}), /*finalize=*/true)};
        BOOST_REQUIRE(!result);
        BOOST_CHECK(result.error() == common::PSBTError::INCOMPLETE);
        BOOST_CHECK(bad.inputs[Spend::SPEND_INPUT].final_script_witness.IsNull());
        BOOST_CHECK(!FinalizeInput(bad));
        // Only the signer holding the key replaces the bad signature.
        BOOST_CHECK(QuantumSigs(bad).at(MLDSA44().pubkey) == bad_sig);
        PartiallySignedTransaction repaired{bad};
        BOOST_REQUIRE(SignPSBT(repaired, spend.Provider({&MLDSA44()}), /*finalize=*/false));
        BOOST_CHECK(QuantumSigs(repaired).at(MLDSA44().pubkey) != bad_sig);
        BOOST_REQUIRE(FinalizeInput(repaired));
        CHECK_RESULT(spend.VerifyFinal(repaired), SCRIPT_ERR_OK);
        // Combining keeps the signature of the first PSBT.
        auto combined{CombinePSBTs({psbt, bad})};
        BOOST_REQUIRE(combined);
        BOOST_CHECK(QuantumSigs(*combined).at(MLDSA44().pubkey) == good_sig);
    }

    // With the valid signatures the input becomes final. The other records are still there.
    BOOST_CHECK(SignPSBT(psbt, spend.Provider({&Falcon512()}), /*finalize=*/true));
    CHECK_RESULT(spend.VerifyFinal(psbt), SCRIPT_ERR_OK);
    BOOST_CHECK(QuantumSigs(psbt).empty());
    BOOST_CHECK_EQUAL(psbt.inputs[Spend::SPEND_INPUT].m_proprietary.size(), 3U);
    for (const PSBTProprietary& entry : {foreign, other_subtype, no_key}) BOOST_CHECK(psbt.inputs[Spend::SPEND_INPUT].m_proprietary.contains(entry));
}

BOOST_AUTO_TEST_CASE(psbt_bad_first_signature)
{
    const SignKey& a{MLDSA44()};
    const SignKey& b{Falcon512()};
    const SignKey& c{keys[4]};
    Spend spend{MultisigScript(2, {&a, &b, &c})};
    auto signed_psbt{spend.MakePSBT()};
    BOOST_REQUIRE(SignPSBT(signed_psbt, spend.Provider({&a, &b, &c}), /*finalize=*/false));
    const auto sigs{QuantumSigs(signed_psbt)};
    Bytes bad_a{sigs.at(a.pubkey)};
    bad_a[200] ^= 1;
    auto bad{spend.MakePSBT()};
    auto& input{bad.inputs[Spend::SPEND_INPUT]};
    input.witness_script = spend.script;
    input.m_proprietary.insert(bells_psbt::MakeQuantumSig(a.pubkey, bad_a));

    SignatureData missing;
    const auto result{SignPSBT(bad, DUMMY_SIGNING_PROVIDER, /*finalize=*/true, std::nullopt, &missing)};
    BOOST_REQUIRE(!result);
    BOOST_CHECK(result.error() == common::PSBTError::INCOMPLETE);
    BOOST_CHECK(missing.missing_sigs == (std::vector<CKeyID>{CKeyID{Hash160(a.pubkey)}, CKeyID{Hash160(b.pubkey)}, CKeyID{Hash160(c.pubkey)}}));
    BOOST_CHECK(QuantumSigs(bad).at(a.pubkey) == bad_a);

    input.m_proprietary.insert(bells_psbt::MakeQuantumSig(b.pubkey, sigs.at(b.pubkey)));
    auto repaired{bad};
    // Even if only the signer knows the script, A is replaced and valid B is reused.
    repaired.inputs[Spend::SPEND_INPUT].witness_script.clear();
    BOOST_REQUIRE(SignPSBT(repaired, spend.Provider({&a, &b}), /*finalize=*/false));
    BOOST_CHECK(QuantumSigs(repaired).at(a.pubkey) != bad_a);
    BOOST_CHECK(QuantumSigs(repaired).at(b.pubkey) == sigs.at(b.pubkey));
    BOOST_REQUIRE(FinalizeInput(repaired));
    CHECK_RESULT(spend.VerifyFinal(repaired), SCRIPT_ERR_OK);

    for (bool have_c : {false, true}) {
        auto copy{bad};
        auto& in{copy.inputs[Spend::SPEND_INPUT]};
        if (have_c) {
            in.m_proprietary.insert(bells_psbt::MakeQuantumSig(c.pubkey, sigs.at(c.pubkey)));
            BOOST_REQUIRE(FinalizeInput(copy));
        } else {
            BOOST_REQUIRE(SignPSBT(copy, spend.Provider({&c}), /*finalize=*/true));
        }
        BOOST_REQUIRE_EQUAL(in.final_script_witness.stack.size(), 4U);
        BOOST_CHECK(in.final_script_witness.stack[1] == sigs.at(b.pubkey));
        if (have_c) BOOST_CHECK(in.final_script_witness.stack[2] == sigs.at(c.pubkey));
        BOOST_CHECK(QuantumSigs(copy) == (std::map<Bytes, Bytes>{{a.pubkey, bad_a}}));
        CHECK_RESULT(spend.VerifyFinal(RoundTrip(copy)), SCRIPT_ERR_OK);
    }

    // Without all spent outputs the record cannot be checked, even by its owner.
    for (unsigned int index : {0U, Spend::SPEND_INPUT}) {
        auto copy{bad};
        copy.inputs[index].witness_utxo.SetNull();
        SignatureData out;
        const auto res{SignPSBT(copy, spend.Provider({&a}), /*finalize=*/true, std::nullopt, &out)};
        BOOST_REQUIRE(!res);
        BOOST_CHECK(res.error() == (index == Spend::SPEND_INPUT ? common::PSBTError::MISSING_INPUTS : common::PSBTError::INCOMPLETE));
        BOOST_CHECK(std::ranges::find(out.missing_sigs, CKeyID{Hash160(a.pubkey)}) == out.missing_sigs.end());
        BOOST_CHECK(QuantumSigs(copy) == QuantumSigs(bad));
    }
}

BOOST_AUTO_TEST_CASE(psbt_bad_single_and_hybrid_signatures)
{
    for (const SignKey* key : {&MLDSA44(), &EC(), &Schnorr()}) {
        Spend spend{key->pq ? SingleKeyScript(*key) : AllOfScript({key, &Falcon512()})};
        auto psbt{spend.MakePSBT()};
        BOOST_REQUIRE(SignPSBT(psbt, spend.Provider({key, &Falcon512()}), /*finalize=*/false));
        // A damaged hash byte cannot dictate the signer's choice of mode.
        auto& records{psbt.inputs[Spend::SPEND_INPUT].m_proprietary};
        auto record{records.extract(bells_psbt::MakeQuantumSig(key->pubkey, {}))};
        BOOST_REQUIRE(!record.empty());
        record.value().value.back() = SIGHASH_NONE;
        records.insert(std::move(record));
        SignatureData missing;
        BOOST_CHECK(!SignPSBT(psbt, DUMMY_SIGNING_PROVIDER, /*finalize=*/true, std::nullopt, &missing));
        BOOST_CHECK(missing.missing_sigs == std::vector<CKeyID>{CKeyID{Hash160(key->pubkey)}});
        BOOST_REQUIRE(SignPSBT(psbt, spend.Provider({key}), /*finalize=*/true));
        CHECK_RESULT(spend.VerifyFinal(psbt), SCRIPT_ERR_OK);
    }
}

BOOST_AUTO_TEST_CASE(psbt_add_input_treats_quantum_signatures_like_ecdsa)
{
    const CPubKey pubkey{EC().ec.GetPubKey()};
    for (uint32_t version : {0U, 2U}) {
        PartiallySignedTransaction joined{CMutableTransaction{}, version};
        if (version == 2) joined.m_tx_modifiable.emplace().set(0);
        PSBTInput input{version, Txid::FromUint256(uint256{1}), 0};
        input.partial_sigs.emplace(pubkey.GetID(), SigPair{pubkey, Bytes{3, SIGHASH_ALL}});
        input.m_tap_key_sig = Bytes(64, 0x11);
        input.m_proprietary.insert(bells_psbt::MakeQuantumSig(MLDSA44().pubkey, Bytes{1, SIGHASH_ALL}));
        input.m_proprietary.insert(bells_psbt::MakeQuantumSig(EC().pubkey, Bytes{2, SIGHASH_ALL}));
        const PSBTProprietary other{.subtype = 9, .identifier = {'x'}, .key = {0xfc, 1, 'x', 9}, .value = {3}};
        input.m_proprietary.insert(other);
        BOOST_REQUIRE(joined.AddInput(input));
        const auto& added{joined.inputs.back()};
        if (version == 0) {
            BOOST_CHECK(added.partial_sigs.empty());
            BOOST_CHECK(added.m_proprietary == std::set<PSBTProprietary>{other});
        } else {
            BOOST_CHECK(added.partial_sigs == input.partial_sigs);
            BOOST_CHECK(added.m_proprietary == input.m_proprietary);
        }
        BOOST_CHECK(added.m_tap_key_sig == input.m_tap_key_sig);
        BOOST_CHECK_EQUAL(input.m_proprietary.size(), 3U);
    }
}

BOOST_AUTO_TEST_CASE(psbt_v2_signer_replaces_stale_quantum_signature_after_add_input)
{
    Spend spend{SingleKeyScript(MLDSA44())};
    const auto owner{spend.Provider({&MLDSA44()})};
    auto original{spend.MakePSBT()};
    // SIGHASH_ALL commits to a different first input in the original transaction.
    ++original.inputs[0].prev_out;
    BOOST_REQUIRE(SignPSBT(original, owner, /*finalize=*/false));
    const Bytes old_sig{QuantumSigs(original).at(MLDSA44().pubkey)};

    auto joined{spend.MakePSBT()};
    BOOST_REQUIRE_EQUAL(joined.GetVersion(), 2U);
    joined.inputs.pop_back();
    joined.m_tx_modifiable.emplace().set(0);
    BOOST_REQUIRE(joined.AddInput(original.inputs[Spend::SPEND_INPUT]));
    BOOST_CHECK(QuantumSigs(joined).at(MLDSA44().pubkey) == old_sig);
    BOOST_CHECK(!FinalizeInput(joined));
    BOOST_CHECK(QuantumSigs(joined).at(MLDSA44().pubkey) == old_sig);
    BOOST_REQUIRE(SignPSBT(joined, owner, /*finalize=*/false));
    BOOST_CHECK(QuantumSigs(joined).at(MLDSA44().pubkey) != old_sig);
    BOOST_REQUIRE(FinalizeInput(joined));
    CHECK_RESULT(spend.VerifyFinal(joined), SCRIPT_ERR_OK);
}

// All signers of an input use one hash type.
BOOST_AUTO_TEST_CASE(psbt_hash_type)
{
    const std::vector<const SignKey*> script_keys{&MLDSA44(), &Schnorr()};
    const int other_type{SIGHASH_SINGLE | SIGHASH_ANYONECANPAY};
    Spend spend{AllOfScript(script_keys)};
    PartiallySignedTransaction psbt{spend.MakePSBT()};
    BOOST_CHECK(!SignPSBT(psbt, spend.Provider({&MLDSA44()}), /*finalize=*/true, other_type));
    BOOST_REQUIRE(psbt.inputs[Spend::SPEND_INPUT].sighash_type);
    BOOST_CHECK_EQUAL(*psbt.inputs[Spend::SPEND_INPUT].sighash_type, other_type);
    BOOST_CHECK_EQUAL(QuantumSigs(psbt).at(MLDSA44().pubkey).back(), other_type);
    psbt = RoundTrip(psbt);

    // The second signer has to name the hash type that the PSBT asks for.
    for (const std::optional<int> hash_type : {std::optional<int>{}, std::optional<int>{SIGHASH_ALL}, std::optional<int>{SIGHASH_NONE}}) {
        PartiallySignedTransaction copy{psbt};
        const auto result{SignPSBT(copy, spend.Provider({&Schnorr()}), /*finalize=*/true, hash_type)};
        BOOST_REQUIRE(!result);
        BOOST_CHECK(result.error() == common::PSBTError::SIGHASH_MISMATCH);
        BOOST_CHECK(KeysOf(QuantumSigs(copy)) == std::set<Bytes>{MLDSA44().pubkey});
    }
    BOOST_CHECK(SignPSBT(psbt, spend.Provider({&Schnorr()}), /*finalize=*/true, other_type));
    BOOST_REQUIRE_EQUAL(psbt.inputs[Spend::SPEND_INPUT].final_script_witness.stack.size(), 3U);
    for (size_t i = 0; i < 2; ++i) BOOST_CHECK_EQUAL(psbt.inputs[Spend::SPEND_INPUT].final_script_witness.stack[i].back(), other_type);
    CHECK_RESULT(spend.VerifyFinal(psbt), SCRIPT_ERR_OK);

    // A signature in the PSBT with another hash type than the one that is signed with, and no hash type named in the PSBT.
    PartiallySignedTransaction mixed{spend.MakePSBT()};
    BOOST_CHECK(!SignPSBT(mixed, spend.Provider({&MLDSA44()}), /*finalize=*/true, other_type));
    mixed.inputs[Spend::SPEND_INPUT].sighash_type.reset();
    for (const std::optional<int> hash_type : {std::optional<int>{}, std::optional<int>{SIGHASH_DEFAULT}, std::optional<int>{SIGHASH_ALL}}) {
        PartiallySignedTransaction copy{mixed};
        const auto result{SignPSBT(copy, spend.Provider({&Schnorr()}), /*finalize=*/true, hash_type)};
        BOOST_REQUIRE(!result);
        BOOST_CHECK(result.error() == common::PSBTError::SIGHASH_MISMATCH);
        BOOST_CHECK(KeysOf(QuantumSigs(copy)) == std::set<Bytes>{MLDSA44().pubkey});
    }

    // The default stands for ALL: signatures made with either go together.
    PartiallySignedTransaction usual{spend.MakePSBT()};
    BOOST_CHECK(!SignPSBT(usual, spend.Provider({&MLDSA44()}), /*finalize=*/true, SIGHASH_DEFAULT));
    BOOST_CHECK(!usual.inputs[Spend::SPEND_INPUT].sighash_type);
    BOOST_CHECK_EQUAL(QuantumSigs(usual).at(MLDSA44().pubkey).back(), SIGHASH_ALL);
    BOOST_CHECK(SignPSBT(usual, spend.Provider({&Schnorr()}), /*finalize=*/true, SIGHASH_ALL));
    CHECK_RESULT(spend.VerifyFinal(usual), SCRIPT_ERR_OK);
    PartiallySignedTransaction reversed{spend.MakePSBT()};
    BOOST_CHECK(!SignPSBT(reversed, spend.Provider({&MLDSA44()}), /*finalize=*/true, SIGHASH_ALL));
    BOOST_CHECK(SignPSBT(reversed, spend.Provider({&Schnorr()}), /*finalize=*/true, SIGHASH_DEFAULT));
    CHECK_RESULT(spend.VerifyFinal(reversed), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_SUITE_END()
